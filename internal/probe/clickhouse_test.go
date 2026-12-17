package probe

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// chServer speaks enough of ClickHouse's native protocol to answer a client
// Hello: its own Hello for user nt with password, else an exception. A
// non-nil cfg makes it TLS only.
func chServer(t *testing.T, cfg *tls.Config, password string) (string, string) {
	t.Helper()
	return serve(t, func(c net.Conn) {
		if cfg != nil {
			tc := tls.Server(c, cfg)
			if tc.Handshake() != nil {
				return
			}
			c = tc
		}
		rd := bufio.NewReader(c)
		if kind, err := binary.ReadUvarint(rd); err != nil || kind != chClientHello {
			return
		}
		name, _ := chReadString(rd)
		_, _ = binary.ReadUvarint(rd)
		_, _ = binary.ReadUvarint(rd)
		_, _ = binary.ReadUvarint(rd)
		db, _ := chReadString(rd)
		user, _ := chReadString(rd)
		pass, err := chReadString(rd)
		if err != nil || name == "" || db != "" {
			return
		}
		var b bytes.Buffer
		if user != "nt" || pass != password {
			chUvarint(&b, chServerException)
			_ = binary.Write(&b, binary.LittleEndian, int32(516))
			chString(&b, "DB::Exception")
			chString(&b, fmt.Sprintf("%s: Authentication failed: password is incorrect, or there is no user with such name.", user))
			chString(&b, "stack")
			b.WriteByte(0)
		} else {
			chUvarint(&b, chServerHello)
			chString(&b, "ClickHouse")
		}
		_, _ = c.Write(b.Bytes())
	})
}

func TestClickHouse(t *testing.T) {
	host, port := chServer(t, nil, "s3cret")
	base := Target{Kind: ClickHouse, Host: lit(net.JoinHostPort(host, port)), User: lit("nt"), Password: Setting{Env: "PW"}, By: []string{"Deployment/datacore"}}
	r := check1(t, base, dsOpts(nil, map[string]string{"PW": "s3cret"}))
	if !r.OK() || r.Addr != net.JoinHostPort(host, port) || r.User != "nt" {
		t.Fatalf("right password: %+v", r)
	}
	r = check1(t, base, dsOpts(nil, map[string]string{"PW": "wrong"}))
	if r.Step != StepAuth || !strings.Contains(r.Error, "Authentication failed") || !strings.Contains(r.Error, "(Code: 516)") {
		t.Fatalf("wrong password: %+v", r)
	}
	skip := base
	skip.SkipLogin = "its password comes from the Secret ext-ch, which is not in the namespace yet"
	if r = check1(t, skip, dsOpts(nil, nil)); !r.OK() || !strings.Contains(r.Note, "ext-ch") {
		t.Fatalf("no password Secret: reached, login not checked: %+v", r)
	}
}

func TestClickHouseTLS(t *testing.T) {
	cfg, roots, _ := serverTLS(t)
	host, port := chServer(t, cfg, "s3cret")
	base := Target{Kind: ClickHouse, Host: lit(net.JoinHostPort(host, port)), User: lit("nt"), Password: Setting{Env: "PW"}, TLS: lit("true")}
	env := map[string]string{"PW": "s3cret"}
	if r := check1(t, base, dsOpts(roots, env)); !r.OK() {
		t.Fatalf("TLS, trusted: %+v", r)
	}
	if r := check1(t, base, dsOpts(nil, env)); r.Step != StepTLS {
		t.Fatalf("TLS, untrusted certificate: %+v", r)
	}
	plain := base
	plain.TLS = lit("false")
	if r := check1(t, plain, dsOpts(roots, env)); r.Step != StepTLS || !strings.Contains(r.Error, "TLS") {
		t.Fatalf("plaintext to a TLS port: %+v", r)
	}
}

// chHTTP answers SELECT 1 for user nt with password, as ClickHouse's HTTP
// interface does.
func chHTTP(password string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth()
		if r.URL.Query().Get("query") != "SELECT 1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if user != "nt" || pass != password {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "Code: 516. DB::Exception: "+user+": Authentication failed: password is incorrect, or there is no user with such name. (AUTHENTICATION_FAILED)\n")
			return
		}
		_, _ = io.WriteString(w, "1\n")
	})
}

func TestClickHouseHTTP(t *testing.T) {
	srv := httptest.NewServer(chHTTP("s3cret"))
	t.Cleanup(srv.Close)
	base := Target{Kind: ClickHouseHTTP, Host: lit(srv.URL), User: lit("nt"), Password: Setting{Env: "PW"}}
	r := check1(t, base, dsOpts(nil, map[string]string{"PW": "s3cret"}))
	if !r.OK() || r.Addr != strings.TrimPrefix(srv.URL, "http://") {
		t.Fatalf("right password: %+v", r)
	}
	r = check1(t, base, dsOpts(nil, map[string]string{"PW": "wrong"}))
	if r.Step != StepAuth || !strings.Contains(r.Error, "HTTP 401") || !strings.Contains(r.Error, "Authentication failed") || strings.Contains(r.Error, "wrong") {
		t.Fatalf("wrong password: %+v", r)
	}
	bad := base
	bad.Host = lit("ch.example.com:8123")
	if r = check1(t, bad, dsOpts(nil, nil)); r.Step != StepConfig {
		t.Fatalf("endpoint without a scheme: %+v", r)
	}
}

func TestClickHouseHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(chHTTP("s3cret"))
	t.Cleanup(srv.Close)
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	base := Target{Kind: ClickHouseHTTP, Host: lit(srv.URL), User: lit("nt"), Password: Setting{Env: "PW"}}
	env := map[string]string{"PW": "s3cret"}
	if r := check1(t, base, dsOpts(roots, env)); !r.OK() {
		t.Fatalf("HTTPS, trusted: %+v", r)
	}
	if r := check1(t, base, dsOpts(nil, env)); r.Step != StepTLS {
		t.Fatalf("HTTPS, untrusted certificate: %+v", r)
	}
	plain := base
	plain.Host = lit(strings.Replace(srv.URL, "https://", "http://", 1))
	if r := check1(t, plain, dsOpts(roots, env)); r.Step != StepTLS {
		t.Fatalf("http:// to an HTTPS port: %+v", r)
	}
}
