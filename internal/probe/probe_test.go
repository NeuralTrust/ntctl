package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// target is a TLS server whose certificate is valid for 127.0.0.1.
func target(t *testing.T) (addr string, roots *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	roots = x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return strings.TrimPrefix(srv.URL, "https://"), roots
}

func direct(*url.URL) (*url.URL, error) { return nil, nil }

func opts(roots *x509.CertPool) Options {
	return Options{Proxy: direct, Timeout: 5 * time.Second, TLSConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
}

func one(t *testing.T, addr string, o Options) Result {
	t.Helper()
	rs, err := CheckAll(context.Background(), []string{addr}, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("got %d results", len(rs))
	}
	return rs[0]
}

func TestDirectOK(t *testing.T) {
	addr, roots := target(t)
	r := one(t, addr, opts(roots))
	if !r.OK() || r.Error != "" || r.Proxy != "" {
		t.Fatalf("got %+v", r)
	}
}

func TestUnknownCAFailsAtTLS(t *testing.T) {
	addr, _ := target(t)
	r := one(t, addr, opts(x509.NewCertPool()))
	if r.Step != StepTLS || !strings.Contains(r.Error, "certificate") {
		t.Fatalf("got %+v", r)
	}
}

func TestDNSFailure(t *testing.T) {
	o := opts(nil)
	o.Resolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no DNS server")
	}}
	r := one(t, "config-sync.example.test:443", o)
	if r.Step != StepDNS {
		t.Fatalf("got %+v", r)
	}
}

func TestTCPRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	r := one(t, addr, opts(nil))
	if r.Step != StepTCP {
		t.Fatalf("got %+v", r)
	}
}

// A mail server is dialed directly even when there is a proxy: over TLS for
// smtps, up to the connection for smtp, whose TLS comes later in the session.
func TestMailServer(t *testing.T) {
	addr, roots := target(t)
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plain.Close() })
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("220 mail.example.com ESMTP\r\n"))
			_ = c.Close()
		}
	}()
	o := opts(roots)
	o.Proxy = via(&url.URL{Scheme: "http", Host: closedAddr(t)})
	for _, c := range []struct{ name, addr, step string }{
		{"TLS", SMTPS + addr, StepOK},
		{"TLS to a STARTTLS server", SMTPS + plain.Addr().String(), StepTLS},
		{"plain", SMTP + plain.Addr().String(), StepOK},
		{"refused", SMTP + closedAddr(t), StepTCP},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := one(t, c.addr, o)
			if r.Step != c.step || r.Addr != c.addr || r.Proxy != "" {
				t.Errorf("got %+v, want step %s", r, c.step)
			}
			if r.Step == StepTLS && !strings.Contains(r.Error, NotTLS) {
				t.Errorf("error = %q, want one that says the server does not speak TLS", r.Error)
			}
		})
	}
}

func TestBadAddress(t *testing.T) {
	if r := one(t, "no-port", opts(nil)); r.Step != StepDNS {
		t.Fatalf("got %+v", r)
	}
}

// proxyServer is a CONNECT proxy that wants user:pass when auth is set, and
// tunnels only to allowed.
func proxyServer(t *testing.T, auth bool, allowed string) *url.URL {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if auth {
			user, pass, ok := (&http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}).BasicAuth()
			if !ok || user != "user" || pass != "pass" {
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
		}
		if r.Host != allowed {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() { _, _ = io.Copy(up, buf); _ = up.Close() }()
		go func() { _, _ = io.Copy(conn, up); _ = conn.Close() }()
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return u
}

func via(p *url.URL) func(*url.URL) (*url.URL, error) {
	return func(*url.URL) (*url.URL, error) { return p, nil }
}

func TestProxy(t *testing.T) {
	addr, roots := target(t)
	open := proxyServer(t, false, addr)
	locked := proxyServer(t, true, addr)
	withCreds := func(u *url.URL, pass string) *url.URL {
		c := *u
		c.User = url.UserPassword("user", pass)
		return &c
	}
	for _, tc := range []struct {
		name, addr, step, errHas string
		proxy                    *url.URL
	}{
		{"tunnel", addr, StepOK, "", open},
		{"credentials accepted", addr, StepOK, "", withCreds(locked, "pass")},
		{"no credentials", addr, StepProxyAuth, "carries none", locked},
		{"wrong credentials", addr, StepProxyAuth, "refuses the credentials", withCreds(locked, "wrong")},
		{"tunnel refused", "127.0.0.1:1", StepProxy, "refused the tunnel", open},
		{"proxy down", addr, StepProxy, "proxy", &url.URL{Scheme: "http", Host: closedAddr(t)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(roots)
			o.Proxy = via(tc.proxy)
			r := one(t, tc.addr, o)
			if r.Step != tc.step || !strings.Contains(r.Error, tc.errHas) {
				t.Fatalf("got %+v", r)
			}
			if strings.Contains(r.Error+r.Proxy, "pass") || strings.Contains(r.Error+r.Proxy, "wrong") {
				t.Fatalf("a password leaked: %+v", r)
			}
			if r.Proxy == "" {
				t.Fatalf("the proxy is not named: %+v", r)
			}
		})
	}
}

func closedAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := l.Addr().String()
	_ = l.Close()
	return a
}

func TestCAFile(t *testing.T) {
	addr, _ := target(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	// httptest servers share one certificate, so trusting srv's trusts addr's.
	r := one(t, addr, Options{Proxy: direct, CAFile: ca})
	if !r.OK() {
		t.Fatalf("got %+v", r)
	}

	empty := filepath.Join(dir, "empty.crt")
	if err := os.WriteFile(empty, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckAll(context.Background(), []string{addr}, Options{CAFile: empty}); err == nil {
		t.Fatal("a bundle with no certificate was accepted")
	}
	if _, err := CheckAll(context.Background(), []string{addr}, Options{CAFile: filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("a missing bundle was accepted")
	}
}

func TestResultsSorted(t *testing.T) {
	o := opts(nil)
	rs, err := CheckAll(context.Background(), []string{"z:x", "a:x", "m:x"}, o)
	if err != nil {
		t.Fatal(err)
	}
	if rs[0].Addr != "a:x" || rs[2].Addr != "z:x" {
		t.Fatalf("not sorted: %+v", rs)
	}
}

func TestEncodeDecode(t *testing.T) {
	in := []Result{{Addr: "a:443", Step: StepOK}, {Addr: "b:443", Step: StepTLS, Error: "x509: unknown authority"}}
	var b bytes.Buffer
	b.WriteString("some log line\n")
	if err := Encode(&b, in); err != nil {
		t.Fatal(err)
	}
	b.WriteString("trailing\n")
	out, err := Decode(b.String())
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[1].Error != in[1].Error {
		t.Fatalf("got %+v", out)
	}
	if _, err := Decode("panic: boom\n"); err == nil {
		t.Fatal("decoded a log with no report")
	}
}

func TestRedactURL(t *testing.T) {
	u, _ := url.Parse("http://user:secret@proxy.corp:3128")
	if got := redactURL(u); strings.Contains(got, "secret") || !strings.Contains(got, "user@proxy.corp:3128") {
		t.Fatalf("got %s", got)
	}
}
