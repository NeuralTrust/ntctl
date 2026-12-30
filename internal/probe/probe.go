// Package probe checks, from inside the cluster, that a release can reach the
// endpoints it dials outside it, and reach and log in to its PostgreSQL and
// Redis. `ntctl probe` runs CheckAll and CheckDatastores in a short-lived pod
// (see Pod); the result says at which step a connection fails: the name, the
// connection, TLS, the proxy and its credentials, or the login.
package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpproxy"
)

// Schemes of an address that is a mail server. A workload dials it directly,
// never through the HTTP proxy. SMTPS is TLS from the first byte; SMTP starts
// in plain text, and TLS, when the server offers it, comes later in the
// session (STARTTLS), which the check does not go into.
const (
	SMTP  = "smtp://"
	SMTPS = "smtps://"
)

// NotTLS is part of the error of a TLS step whose server answered something
// other than TLS, as crypto/tls words it: not a certificate that is refused.
const NotTLS = "does not look like a TLS handshake"

// Steps a check stops at. OK means the TLS handshake completed, or the
// connection for an SMTP address.
const (
	StepOK        = "ok"
	StepDNS       = "dns"
	StepTCP       = "tcp"
	StepTLS       = "tls"
	StepProxy     = "proxy"
	StepProxyAuth = "proxy-auth"
)

// Result is one endpoint's or datastore's outcome. Error is the failing
// step's error, with no credential in it.
type Result struct {
	Addr  string `json:"addr"`
	Step  string `json:"step"`
	Proxy string `json:"proxy,omitempty"`
	Error string `json:"error,omitempty"`
	// Kind is empty for an endpoint, else Postgres or Redis; the fields
	// below are a datastore's.
	Kind     string   `json:"kind,omitempty"`
	User     string   `json:"user,omitempty"`
	Database string   `json:"database,omitempty"`
	By       []string `json:"by,omitempty"`
	// Credential says where the password came from; Note what was not
	// checked.
	Credential string `json:"credential,omitempty"`
	Note       string `json:"note,omitempty"`
}

// OK reports whether the endpoint was reached.
func (r Result) OK() bool { return r.Step == StepOK }

// Options are how the pod reaches the endpoints: the proxy the workloads use
// (from the environment, as the chart sets it) and the CA bundle they trust
// on top of the system roots.
type Options struct {
	// Proxy picks the proxy for a URL; nil reads HTTPS_PROXY and NO_PROXY.
	Proxy func(*url.URL) (*url.URL, error)
	// CAFile is a PEM bundle trusted next to the system roots; "" adds none.
	CAFile  string
	Timeout time.Duration
	// Resolver and Dialer default to the system's; tests replace them.
	Resolver *net.Resolver
	Dialer   *net.Dialer
	// TLSConfig is used as is when set (tests); otherwise built from CAFile.
	TLSConfig *tls.Config
	// SystemRoots are what a datastore client trusts when it names no CA of
	// its own; nil is the system's. Tests replace them.
	SystemRoots *x509.CertPool
	// Getenv reads the pod's environment; nil is os.Getenv.
	Getenv func(string) string
}

// CheckAll checks every address concurrently and returns the results sorted
// by address.
func CheckAll(ctx context.Context, addrs []string, o Options) ([]Result, error) {
	o, err := o.withDefaults()
	if err != nil {
		return nil, err
	}
	out := make([]Result, len(addrs))
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = check(ctx, a, o)
		}()
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out, nil
}

func (o Options) withDefaults() (Options, error) {
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Proxy == nil {
		f := httpproxy.FromEnvironment().ProxyFunc()
		o.Proxy = func(u *url.URL) (*url.URL, error) { return f(u) }
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.Dialer == nil {
		o.Dialer = &net.Dialer{}
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.TLSConfig == nil {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if o.CAFile != "" {
			pem, err := os.ReadFile(o.CAFile)
			if err != nil {
				return o, fmt.Errorf("reading the CA bundle: %w", err)
			}
			if !roots.AppendCertsFromPEM(pem) {
				return o, fmt.Errorf("the CA bundle %s holds no PEM certificate", o.CAFile)
			}
		}
		o.TLSConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return o, nil
}

// check reaches addr (host:port) the way a workload would: through the proxy
// when the environment names one for it, else directly, then completes a TLS
// handshake that verifies the certificate for the host. A mail server
// (smtp://host:port, smtps://host:port) is dialed without the proxy, and
// without TLS for smtp.
func check(ctx context.Context, addr string, o Options) Result {
	r := Result{Addr: addr}
	addr, plain := strings.CutPrefix(addr, SMTP)
	addr, mail := strings.CutPrefix(addr, SMTPS)
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		r.Step, r.Error = StepDNS, err.Error()
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	var proxy *url.URL
	if !plain && !mail {
		if proxy, err = o.Proxy(&url.URL{Scheme: "https", Host: addr}); err != nil {
			r.Step, r.Error = StepProxy, err.Error()
			return r
		}
	}
	var conn net.Conn
	if proxy != nil {
		r.Proxy = redactURL(proxy)
		var step string
		conn, step, err = connect(ctx, proxy, addr, o)
		if err != nil {
			r.Step, r.Error = step, err.Error()
			return r
		}
	} else {
		if _, err := o.Resolver.LookupHost(ctx, host); err != nil {
			r.Step, r.Error = StepDNS, err.Error()
			return r
		}
		if conn, err = o.Dialer.DialContext(ctx, "tcp", addr); err != nil {
			r.Step, r.Error = StepTCP, err.Error()
			return r
		}
	}
	defer func() { _ = conn.Close() }()
	if plain {
		r.Step = StepOK
		return r
	}
	cfg := o.TLSConfig.Clone()
	cfg.ServerName = host
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		r.Step, r.Error = StepTLS, err.Error()
		return r
	}
	_ = tc.Close()
	r.Step = StepOK
	return r
}

// connect opens a tunnel to addr through an HTTP proxy with CONNECT. The step
// it returns on failure tells a proxy that cannot be reached or refuses the
// tunnel (proxy) from one that refuses its credentials (proxy-auth).
func connect(ctx context.Context, proxy *url.URL, addr string, o Options) (net.Conn, string, error) {
	paddr := proxy.Host
	if proxy.Port() == "" {
		port := "80"
		if proxy.Scheme == "https" {
			port = "443"
		}
		paddr = net.JoinHostPort(proxy.Hostname(), port)
	}
	conn, err := o.Dialer.DialContext(ctx, "tcp", paddr)
	if err != nil {
		return nil, StepProxy, fmt.Errorf("proxy %s: %w", redactURL(proxy), err)
	}
	if proxy.Scheme == "https" {
		cfg := o.TLSConfig.Clone()
		cfg.ServerName = proxy.Hostname()
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, StepProxy, fmt.Errorf("proxy %s: TLS: %w", redactURL(proxy), err)
		}
		conn = tc
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u := proxy.User; u != nil {
		pass, _ := u.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pass)))
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, StepProxy, fmt.Errorf("proxy %s: %w", redactURL(proxy), err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		_ = conn.Close()
		return nil, StepProxy, fmt.Errorf("proxy %s: %w", redactURL(proxy), err)
	}
	if resp.StatusCode/100 != 2 {
		// A 2xx answer to CONNECT has no body: the tunnel follows, so it is
		// never read here.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
	switch {
	case resp.StatusCode == http.StatusProxyAuthRequired:
		_ = conn.Close()
		what := "asks for credentials, and the proxy URL carries none"
		if proxy.User != nil {
			what = "refuses the credentials in the proxy URL"
		}
		return nil, StepProxyAuth, fmt.Errorf("proxy %s %s (%s)", redactURL(proxy), what, resp.Status)
	case resp.StatusCode/100 != 2:
		_ = conn.Close()
		return nil, StepProxy, fmt.Errorf("proxy %s refused the tunnel to %s: %s", redactURL(proxy), addr, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, "", nil
}

// redactURL drops the password from a proxy URL.
func redactURL(u *url.URL) string {
	c := *u
	if c.User != nil {
		c.User = url.User(c.User.Username())
	}
	return c.String()
}

// Encode writes the results as the one JSON document Pod reads back.
func Encode(w io.Writer, rs []Result) error {
	return json.NewEncoder(w).Encode(report{Marker: marker, Results: rs})
}

// Decode finds the report in a pod's log, which may hold other lines.
func Decode(log string) ([]Result, error) {
	for _, line := range strings.Split(log, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, marker) {
			continue
		}
		var r report
		if err := json.Unmarshal([]byte(line), &r); err == nil && r.Marker == marker {
			return r.Results, nil
		}
	}
	return nil, errors.New("the probe wrote no report")
}

const marker = "ntctl-egress-probe/v1"

type report struct {
	Marker  string   `json:"report"`
	Results []Result `json:"results"`
}
