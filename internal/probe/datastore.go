package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5/pgconn"
)

// Steps a datastore check stops at, besides dns, tcp and tls.
const (
	// StepConfig: the settings do not name a usable host or port.
	StepConfig = "config"
	// StepAuth: the server refuses the user or the password.
	StepAuth = "auth"
	// StepDatabase: the login works but the database is missing or closed
	// to the user.
	StepDatabase = "database"
	// StepServer: the server refused for another reason.
	StepServer = "server"
)

// Datastore kinds.
const (
	Postgres = "postgres"
	Redis    = "redis"
	// ClickHouse is the native protocol; Host is host:port.
	ClickHouse = "clickhouse"
	// ClickHouseHTTP is the HTTP interface; Host is the endpoint URL.
	ClickHouseHTTP = "clickhouse-http"
)

// Setting is one datastore setting as the probe pod reads it: the variable
// Env when the pod spec fills it from a Secret and it is not empty, else
// Value.
type Setting struct {
	Value string `json:"v,omitempty"`
	Env   string `json:"e,omitempty"`
}

// Target is a datastore the probe logs in to, as the workloads that By names
// do. No credential is in it: the password is read from Env.
type Target struct {
	Kind     string  `json:"kind"`
	Host     Setting `json:"host"`
	Port     Setting `json:"port,omitzero"`
	User     Setting `json:"user,omitzero"`
	Password Setting `json:"password,omitzero"`
	Database Setting `json:"database,omitzero"`
	SSLMode  Setting `json:"sslMode,omitzero"`
	Login    Setting `json:"login,omitzero"`
	TLS      Setting `json:"tls,omitzero"`
	Insecure Setting `json:"insecure,omitzero"`
	// CAFile is the CA bundle a Redis client trusts instead of the system
	// roots, as mounted in the pod.
	CAFile string `json:"caFile,omitempty"`
	// Credential says where the password comes from, for the report.
	Credential string `json:"credential,omitempty"`
	// SkipLogin, when set, says why the login is not tried: only the
	// connection and TLS are checked.
	SkipLogin string   `json:"skipLogin,omitempty"`
	By        []string `json:"by,omitempty"`
}

// CheckDatastores checks every target concurrently, in their order.
func CheckDatastores(ctx context.Context, ts []Target, o Options) ([]Result, error) {
	o, err := o.withDefaults()
	if err != nil {
		return nil, err
	}
	out := make([]Result, len(ts))
	var wg sync.WaitGroup
	for i, t := range ts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = checkDatastore(ctx, t, o)
		}()
	}
	wg.Wait()
	return out, nil
}

func (o Options) get(s Setting) string {
	if s.Env != "" {
		if v := strings.TrimSpace(o.Getenv(s.Env)); v != "" {
			return v
		}
	}
	return strings.TrimSpace(s.Value)
}

// iamLogin reports whether a login setting names a cloud token rather than a
// password: only the workloads' identity can mint one.
func iamLogin(login string) bool {
	switch strings.ToLower(login) {
	case "", "default", "password":
		return false
	}
	return true
}

func checkDatastore(ctx context.Context, t Target, o Options) Result {
	r := Result{Kind: t.Kind, By: t.By, Credential: t.Credential}
	host, user := o.get(t.Host), o.get(t.User)
	port := o.get(t.Port)
	var endpoint *url.URL
	switch t.Kind {
	case ClickHouse:
		if h, p, err := net.SplitHostPort(host); err == nil {
			host, port = h, p
		}
	case ClickHouseHTTP:
		u, err := url.Parse(host)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			r.Addr, r.User = host, user
			r.Step, r.Error = StepConfig, fmt.Sprintf("the endpoint %q is not an http:// or https:// URL", host)
			return r
		}
		endpoint, host, port = u, u.Hostname(), u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
	}
	if port == "" {
		port = map[string]string{Postgres: "5432", Redis: "6379", ClickHouse: "9000"}[t.Kind]
	}
	r.Addr = net.JoinHostPort(host, port)
	r.User = user
	if t.Kind == Postgres {
		r.Database = o.get(t.Database)
		if r.Database == "" {
			r.Database = user
		}
	}
	if host == "" {
		r.Step, r.Error = StepConfig, "no host is set"
		return r
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		r.Step, r.Error = StepConfig, fmt.Sprintf("the port %q is not a port number", port)
		return r
	}
	login := o.get(t.Login)
	switch {
	case t.SkipLogin != "":
		r.Note = "login not checked: " + t.SkipLogin
	case iamLogin(login):
		r.Note = "login not checked: the workloads log in with a " + strings.ToLower(login) + " IAM token, which only their identity can mint"
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	if _, err := o.Resolver.LookupHost(ctx, host); err != nil {
		r.Step, r.Error = StepDNS, err.Error()
		return r
	}
	conn, err := o.Dialer.DialContext(ctx, "tcp", r.Addr)
	if err != nil {
		r.Step, r.Error = StepTCP, err.Error()
		return r
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	switch t.Kind {
	case Postgres:
		r.Step, r.Error = checkPostgres(ctx, conn, t, o, host, port, user, r.Database, r.Note != "")
	case ClickHouse:
		r.Step, r.Error = checkClickHouse(conn, t, o, host, user, r.Note != "")
	case ClickHouseHTTP:
		r.Step, r.Error = checkClickHouseHTTP(ctx, conn, t, o, endpoint, user, r.Note != "")
	default:
		r.Step, r.Error = checkRedis(conn, t, o, host, r.Note != "")
	}
	if r.Step == StepTLS {
		r.Error = strings.TrimPrefix(r.Error, "tls: ") // the step already says it
	}
	return r
}

// sslMode normalises the chart's PostgreSQL TLS setting to a libpq sslmode.
// The console's POSTGRES_SSL also takes true and false.
func sslMode(v string) string {
	switch strings.ToLower(v) {
	case "":
		return "prefer"
	case "true", "on", "1":
		return "require"
	case "false", "off", "0", "no-verify":
		if strings.EqualFold(v, "no-verify") {
			return "require"
		}
		return "disable"
	}
	return strings.ToLower(v)
}

// checkPostgres logs in as the workloads do, with pgconn and their sslmode.
// With noLogin it only negotiates TLS: no login is attempted, so none fails
// on the server.
func checkPostgres(ctx context.Context, conn net.Conn, t Target, o Options, host, port, user, db string, noLogin bool) (string, string) {
	mode := sslMode(o.get(t.SSLMode))
	if noLogin {
		defer func() { _ = conn.Close() }()
		return pgTLS(ctx, conn, mode, host, o)
	}
	_ = conn.Close()
	cfg, err := pgconn.ParseConfig(fmt.Sprintf("host=%s port=%s user=%s dbname=%s sslmode=%s", pgQuote(host), port, pgQuote(user), pgQuote(db), pgQuote(mode)))
	if err != nil {
		return StepConfig, err.Error()
	}
	cfg.Password = o.get(t.Password)
	cfg.ConnectTimeout = o.Timeout
	cfg.DialFunc = o.Dialer.DialContext
	cfg.LookupFunc = o.Resolver.LookupHost
	pc, err := pgconn.ConnectConfig(ctx, cfg)
	if err != nil {
		msg := pgMessage(err)
		if strings.Contains(msg, "server refused TLS connection") {
			msg = "the server does not accept TLS, and sslmode is " + mode
		}
		return pgStep(err), msg
	}
	_ = pc.Close(ctx)
	return StepOK, ""
}

// pgTLS sends PostgreSQL's SSLRequest and, when the server agrees, completes
// the TLS handshake sslmode asks for, then hangs up.
func pgTLS(ctx context.Context, conn net.Conn, mode, host string, o Options) (string, string) {
	if mode == "disable" || mode == "allow" {
		return StepOK, ""
	}
	if _, err := conn.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return StepServer, err.Error()
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(conn, b); err != nil {
		return StepServer, "the server closed the connection: " + err.Error()
	}
	switch b[0] {
	case 'N':
		if mode == "prefer" {
			return StepOK, ""
		}
		return StepTLS, "the server does not accept TLS, and sslmode is " + mode
	case 'S':
	default:
		return StepServer, "the server does not answer as PostgreSQL does"
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: o.SystemRoots}
	switch mode {
	case "require", "prefer":
		cfg.InsecureSkipVerify = true // #nosec G402 -- libpq's require and prefer do not verify the server, nor do the workloads
	case "verify-ca":
		cfg.InsecureSkipVerify = true // #nosec G402 -- the chain is verified below, without the host name, as verify-ca does
		cfg.VerifyConnection = verifyChain(cfg.RootCAs)
	}
	if err := tls.Client(conn, cfg).HandshakeContext(ctx); err != nil {
		return StepTLS, err.Error()
	}
	return StepOK, ""
}

// verifyChain checks the server's chain against roots without the host name.
func verifyChain(roots *x509.CertPool) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("the server sent no certificate")
		}
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter})
		return err
	}
}

func pgQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// pgStep places a pgconn connection error at the step it belongs to.
func pgStep(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch {
		case strings.Contains(pe.Message, "no encryption") || strings.Contains(pe.Message, "SSL off"):
			return StepTLS
		case pe.Code == "28P01" || pe.Code == "28000":
			return StepAuth
		case pe.Code == "3D000" || pe.Code == "42501":
			return StepDatabase
		}
		return StepServer
	}
	var ve *tls.CertificateVerificationError
	var ue x509.UnknownAuthorityError
	var he x509.HostnameError
	msg := err.Error()
	switch {
	case errors.As(err, &ve), errors.As(err, &ue), errors.As(err, &he),
		strings.Contains(msg, "tls:"), strings.Contains(msg, "server refused TLS connection"), strings.Contains(msg, "x509:"):
		return StepTLS
	case strings.Contains(msg, "password") || strings.Contains(msg, "SASL"):
		return StepAuth
	}
	return StepServer
}

// pgMessage is the server's own message when there is one, else pgconn's
// without the address and user it repeats in front ("failed to connect to
// `user=… database=…`: host:port (ip): …").
func pgMessage(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Severity + ": " + pe.Message + " (SQLSTATE " + pe.Code + ")"
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "failed to connect to") {
		if i := strings.Index(msg, "): "); i >= 0 {
			msg = msg[i+3:]
		}
	}
	return strings.TrimPrefix(msg, "tls error: ")
}

// checkRedis speaks to Redis as the workloads' client does: TLS when they
// use it, trusting their CA file or else the system roots, then AUTH when a
// password is set, then PING. With noLogin it sends only PING, and a server
// that asks for a login has still answered.
func checkRedis(conn net.Conn, t Target, o Options, host string, noLogin bool) (string, string) {
	defer func() { _ = conn.Close() }()
	useTLS, _ := strconv.ParseBool(o.get(t.TLS))
	if useTLS {
		insecure, _ := strconv.ParseBool(o.get(t.Insecure))
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: insecure} // #nosec G402 -- the workloads' REDIS_TLS_INSECURE_VERIFY, mirrored
		if t.CAFile != "" {
			pem, err := os.ReadFile(t.CAFile)
			if err != nil {
				return StepTLS, "reading the Redis CA bundle: " + err.Error()
			}
			cfg.RootCAs = x509.NewCertPool()
			if !cfg.RootCAs.AppendCertsFromPEM(pem) {
				return StepTLS, "the Redis CA bundle holds no PEM certificate"
			}
		} else {
			cfg.RootCAs = o.SystemRoots
		}
		tc := tls.Client(conn, cfg)
		if err := tc.Handshake(); err != nil {
			return StepTLS, err.Error()
		}
		conn = tc
	}
	rd := bufio.NewReader(conn)
	cmd := func(args ...string) (string, error) {
		var b strings.Builder
		fmt.Fprintf(&b, "*%d\r\n", len(args))
		for _, a := range args {
			fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
		}
		if _, err := io.WriteString(conn, b.String()); err != nil {
			return "", err
		}
		line, err := rd.ReadString('\n')
		return strings.TrimSpace(line), err
	}
	plainHint := func(err error) (string, string) {
		if !useTLS {
			return StepTLS, "the server closed the connection (" + err.Error() + "): it may accept TLS only, and these workloads do not use TLS"
		}
		return StepServer, "the server closed the connection: " + err.Error()
	}
	user, pass := o.get(t.User), o.get(t.Password)
	if !noLogin && pass != "" {
		args := []string{"AUTH", pass}
		if user != "" {
			args = []string{"AUTH", user, pass}
		}
		reply, err := cmd(args...)
		if err != nil {
			return plainHint(err)
		}
		if !strings.HasPrefix(reply, "+") {
			return StepAuth, "Redis refuses the login: " + strings.TrimPrefix(reply, "-")
		}
	}
	reply, err := cmd("PING")
	if err != nil {
		return plainHint(err)
	}
	switch {
	case strings.HasPrefix(reply, "+"):
		return StepOK, ""
	case strings.HasPrefix(reply, "-NOAUTH") && noLogin:
		return StepOK, ""
	case strings.HasPrefix(reply, "-NOAUTH"):
		return StepAuth, "Redis asks for a password, and none is set"
	}
	return StepServer, "Redis answered PING with " + strings.TrimPrefix(reply, "-")
}
