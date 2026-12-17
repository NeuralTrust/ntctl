package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// serverTLS returns a TLS config valid for 127.0.0.1 and a pool trusting it.
func serverTLS(t *testing.T) (*tls.Config, *x509.CertPool, []byte) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	cfg := &tls.Config{Certificates: srv.TLS.Certificates, MinVersion: tls.VersionTLS12}
	return cfg, roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// serve accepts connections on a local port and hands each to handle.
func serve(t *testing.T, handle func(net.Conn)) (host, port string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				handle(c)
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(l.Addr().String())
	return h, p
}

// redisServer speaks enough RESP for AUTH and PING. A non-nil cfg makes it
// TLS only; an empty password needs no login.
func redisServer(t *testing.T, cfg *tls.Config, password string) (string, string) {
	return serve(t, func(c net.Conn) {
		if cfg != nil {
			tc := tls.Server(c, cfg)
			if tc.Handshake() != nil {
				return
			}
			c = tc
		}
		rd := bufio.NewReader(c)
		authed := password == ""
		for {
			args, err := readRESP(rd)
			if err != nil {
				return
			}
			var reply string
			switch strings.ToUpper(args[0]) {
			case "AUTH":
				switch got := args[len(args)-1]; {
				case password == "":
					reply = "-ERR AUTH <password> called without any password configured for the default user."
				case got == password:
					authed, reply = true, "+OK"
				default:
					reply = "-WRONGPASS invalid username-password pair or user is disabled."
				}
			case "PING":
				reply = "+PONG"
				if !authed {
					reply = "-NOAUTH Authentication required."
				}
			}
			if _, err := io.WriteString(c, reply+"\r\n"); err != nil {
				return
			}
		}
	})
}

func readRESP(rd *bufio.Reader) ([]string, error) {
	line, err := rd.ReadString('\n')
	if err != nil {
		return nil, err
	}
	n, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "*")))
	args := make([]string, n)
	for i := range args {
		if _, err := rd.ReadString('\n'); err != nil {
			return nil, err
		}
		v, err := rd.ReadString('\n')
		if err != nil {
			return nil, err
		}
		args[i] = strings.TrimRight(v, "\r\n")
	}
	return args, nil
}

// pgServer speaks enough of PostgreSQL's protocol to log in with a cleartext
// password. A nil cfg answers SSLRequest with N.
func pgServer(t *testing.T, cfg *tls.Config, password, database string) (string, string) {
	return serve(t, func(c net.Conn) {
		params, ok := pgStartup(c)
		if !ok {
			return
		}
		if params == nil { // SSLRequest
			if cfg == nil {
				_, _ = c.Write([]byte("N"))
			} else {
				_, _ = c.Write([]byte("S"))
				tc := tls.Server(c, cfg)
				if tc.Handshake() != nil {
					return
				}
				c = tc
			}
			if params, ok = pgStartup(c); !ok || params == nil {
				return
			}
		}
		_, _ = c.Write(pgMsg('R', []byte{0, 0, 0, 3})) // cleartext password
		typ := make([]byte, 5)
		if _, err := io.ReadFull(c, typ); err != nil || typ[0] != 'p' {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(typ[1:])-4)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		switch {
		case strings.TrimRight(string(body), "\x00") != password:
			_, _ = c.Write(pgError("28P01", `password authentication failed for user "`+params["user"]+`"`))
		case params["database"] != database:
			_, _ = c.Write(pgError("3D000", `database "`+params["database"]+`" does not exist`))
		default:
			_, _ = c.Write(pgMsg('R', []byte{0, 0, 0, 0}))
			_, _ = c.Write(pgMsg('K', []byte{0, 0, 0, 1, 0, 0, 0, 2}))
			_, _ = c.Write(pgMsg('Z', []byte{'I'}))
			_, _ = io.Copy(io.Discard, c)
		}
	})
}

// pgStartup reads a startup packet: nil params for an SSLRequest.
func pgStartup(c net.Conn) (map[string]string, bool) {
	head := make([]byte, 8)
	if _, err := io.ReadFull(c, head); err != nil {
		return nil, false
	}
	n, code := binary.BigEndian.Uint32(head), binary.BigEndian.Uint32(head[4:])
	if code == 80877103 {
		return nil, true
	}
	rest := make([]byte, n-8)
	if _, err := io.ReadFull(c, rest); err != nil {
		return nil, false
	}
	kv := strings.Split(strings.TrimRight(string(rest), "\x00"), "\x00")
	params := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		params[kv[i]] = kv[i+1]
	}
	return params, true
}

func pgMsg(typ byte, body []byte) []byte {
	out := []byte{typ, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(out[1:], uint32(len(body)+4))
	return append(out, body...)
}

func pgError(code, msg string) []byte {
	var b []byte
	for _, f := range [][2]string{{"S", "FATAL"}, {"V", "FATAL"}, {"C", code}, {"M", msg}} {
		b = append(append(append(b, f[0][0]), f[1]...), 0)
	}
	return pgMsg('E', append(b, 0))
}

// dsOpts reads the pod's environment from env and trusts roots as the
// system's.
func dsOpts(roots *x509.CertPool, env map[string]string) Options {
	if roots == nil {
		roots = x509.NewCertPool()
	}
	return Options{Proxy: direct, Timeout: 5 * time.Second, SystemRoots: roots, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		Getenv: func(k string) string { return env[k] }}
}

func check1(t *testing.T, tg Target, o Options) Result {
	t.Helper()
	rs, err := CheckDatastores(context.Background(), []Target{tg}, o)
	if err != nil || len(rs) != 1 {
		t.Fatalf("CheckDatastores: %v %v", rs, err)
	}
	return rs[0]
}

func lit(v string) Setting { return Setting{Value: v} }

func TestRedis(t *testing.T) {
	host, port := redisServer(t, nil, "s3cret")
	base := Target{Kind: Redis, Host: lit(host), Port: lit(port), Password: Setting{Env: "PW"}, Credential: "Secret external-redis, key REDIS_PASSWORD", By: []string{"Deployment/x"}}
	r := check1(t, base, dsOpts(nil, map[string]string{"PW": "s3cret"}))
	if !r.OK() || r.Kind != Redis || r.Addr != net.JoinHostPort(host, port) || r.By[0] != "Deployment/x" {
		t.Fatalf("right password: %+v", r)
	}
	r = check1(t, base, dsOpts(nil, map[string]string{"PW": "wrong"}))
	if r.Step != StepAuth || !strings.Contains(r.Error, "WRONGPASS") || strings.Contains(r.Error, "wrong") && !strings.Contains(r.Error, "WRONGPASS") {
		t.Fatalf("wrong password: %+v", r)
	}
	if strings.Contains(r.Error, "s3cret") {
		t.Fatal("the password must never be in the report")
	}
	r = check1(t, base, dsOpts(nil, nil))
	if r.Step != StepAuth || !strings.Contains(r.Error, "none is set") {
		t.Fatalf("no password: %+v", r)
	}
	iam := base
	iam.Login = lit("gcp")
	r = check1(t, iam, dsOpts(nil, nil))
	if !r.OK() || !strings.Contains(r.Note, "gcp IAM token") {
		t.Fatalf("IAM: reached, login not checked: %+v", r)
	}
}

func TestRedisTLS(t *testing.T) {
	cfg, roots, caPEM := serverTLS(t)
	host, port := redisServer(t, cfg, "")
	tg := Target{Kind: Redis, Host: lit(host), Port: lit(port), TLS: lit("true")}
	if r := check1(t, tg, dsOpts(roots, nil)); !r.OK() {
		t.Fatalf("trusted by the system roots: %+v", r)
	}
	if r := check1(t, tg, dsOpts(nil, nil)); r.Step != StepTLS {
		t.Fatalf("unknown CA: %+v", r)
	}
	// The workloads' CA file replaces the system roots.
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	withCA := tg
	withCA.CAFile = ca
	if r := check1(t, withCA, dsOpts(nil, nil)); !r.OK() {
		t.Fatalf("CA file: %+v", r)
	}
	insecure := tg
	insecure.Insecure = lit("true")
	if r := check1(t, insecure, dsOpts(nil, nil)); !r.OK() {
		t.Fatalf("REDIS_TLS_INSECURE_VERIFY: %+v", r)
	}
	// A client that does not turn TLS on, against a TLS-only server.
	plain := tg
	plain.TLS = Setting{}
	if r := check1(t, plain, dsOpts(roots, nil)); r.Step != StepTLS || !strings.Contains(r.Error, "TLS only") {
		t.Fatalf("plaintext to a TLS server: %+v", r)
	}
}

func TestPostgres(t *testing.T) {
	host, port := pgServer(t, nil, "s3cret", "ntdb")
	base := Target{Kind: Postgres, Host: lit(host), Port: lit(port), User: lit("nt"), Database: lit("ntdb"), SSLMode: lit("disable"), Password: Setting{Env: "PW"}}
	r := check1(t, base, dsOpts(nil, map[string]string{"PW": "s3cret"}))
	if !r.OK() || r.User != "nt" || r.Database != "ntdb" {
		t.Fatalf("right password: %+v", r)
	}
	r = check1(t, base, dsOpts(nil, map[string]string{"PW": "wrong"}))
	if r.Step != StepAuth || !strings.Contains(r.Error, "28P01") || strings.Contains(r.Error, "wrong") {
		t.Fatalf("wrong password: %+v", r)
	}
	other := base
	other.Database = lit("missing")
	if r := check1(t, other, dsOpts(nil, map[string]string{"PW": "s3cret"})); r.Step != StepDatabase || !strings.Contains(r.Error, "3D000") {
		t.Fatalf("missing database: %+v", r)
	}
	// No database: libpq's default, the user's name.
	noDB := base
	noDB.Database = Setting{}
	if r := check1(t, noDB, dsOpts(nil, map[string]string{"PW": "s3cret"})); r.Database != "nt" || r.Step != StepDatabase {
		t.Fatalf("default database: %+v", r)
	}
	// require against a server without TLS.
	req := base
	req.SSLMode = lit("require")
	if r := check1(t, req, dsOpts(nil, map[string]string{"PW": "s3cret"})); r.Step != StepTLS {
		t.Fatalf("require without TLS: %+v", r)
	}
}

func TestPostgresTLS(t *testing.T) {
	cfg, roots, _ := serverTLS(t)
	host, port := pgServer(t, cfg, "s3cret", "ntdb")
	tg := Target{Kind: Postgres, Host: lit(host), Port: lit(port), User: lit("nt"), Database: lit("ntdb"), SSLMode: lit("require"), Password: Setting{Env: "PW"}}
	if r := check1(t, tg, dsOpts(nil, map[string]string{"PW": "s3cret"})); !r.OK() {
		t.Fatalf("require does not verify: %+v", r)
	}
	// An IAM login negotiates TLS only, as sslmode asks.
	iam := tg
	iam.Login, iam.SSLMode = lit("aws"), lit("verify-full")
	if r := check1(t, iam, dsOpts(roots, nil)); !r.OK() || !strings.Contains(r.Note, "aws IAM token") {
		t.Fatalf("IAM verify-full, trusted: %+v", r)
	}
	if r := check1(t, iam, dsOpts(nil, nil)); r.Step != StepTLS {
		t.Fatalf("IAM verify-full, untrusted: %+v", r)
	}
	iam.SSLMode = lit("verify-ca")
	if r := check1(t, iam, dsOpts(roots, nil)); !r.OK() {
		t.Fatalf("IAM verify-ca: %+v", r)
	}
}

func TestPostgresNoLoginWithoutTLS(t *testing.T) {
	host, port := pgServer(t, nil, "s3cret", "ntdb")
	tg := Target{Kind: Postgres, Host: lit(host), Port: lit(port), SSLMode: lit("require"), SkipLogin: "its password comes from the Secret x, which is not in the namespace yet"}
	r := check1(t, tg, dsOpts(nil, nil))
	if r.Step != StepTLS || !strings.Contains(r.Error, "does not accept TLS") || !strings.Contains(r.Note, "not in the namespace yet") {
		t.Fatalf("got %+v", r)
	}
	tg.SSLMode = lit("prefer")
	if r := check1(t, tg, dsOpts(nil, nil)); !r.OK() {
		t.Fatalf("prefer falls back to plaintext: %+v", r)
	}
}

func TestDatastoreBeforeConnecting(t *testing.T) {
	refused := closedAddr(t)
	h, p, _ := net.SplitHostPort(refused)
	for _, c := range []struct {
		name string
		tg   Target
		step string
	}{
		{"no host", Target{Kind: Redis, Host: Setting{Env: "UNSET"}}, StepConfig},
		{"bad port", Target{Kind: Postgres, Host: lit("db.example.com"), Port: lit("54x2")}, StepConfig},
		{"dns", Target{Kind: Redis, Host: lit("nothing.invalid")}, StepDNS},
		{"tcp", Target{Kind: Postgres, Host: lit(h), Port: lit(p)}, StepTCP},
	} {
		if r := check1(t, c.tg, dsOpts(nil, nil)); r.Step != c.step {
			t.Errorf("%s: %+v, want %s", c.name, r, c.step)
		}
	}
	// Settings read from the environment win over their fallback.
	o := dsOpts(nil, map[string]string{"H": "nothing.invalid"})
	if r := check1(t, Target{Kind: Redis, Host: Setting{Value: "unused.example.com", Env: "H"}}, o); !strings.HasPrefix(r.Addr, "nothing.invalid:") || r.Addr != "nothing.invalid:6379" {
		t.Errorf("env wins, default port: %+v", r)
	}
}

func TestSSLMode(t *testing.T) {
	for in, want := range map[string]string{"": "prefer", "require": "require", "true": "require", "false": "disable", "no-verify": "require", "Verify-Full": "verify-full"} {
		if got := sslMode(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
