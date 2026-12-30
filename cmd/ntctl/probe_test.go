package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

// hookRelease is a release whose one workload uses the Redis at host:port
// with the password in the Secret external-redis, as the chart's preflight
// hook passes it.
func hookRelease(host, port string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: gateway
spec:
  template:
    spec:
      containers:
      - name: gateway
        env:
        - name: REDIS_HOST
          value: "` + host + `"
        - name: REDIS_PORT
          value: "` + port + `"
        - name: REDIS_PASSWORD
          valueFrom:
            secretKeyRef: {name: external-redis, key: REDIS_PASSWORD}
`
}

// redis answers AUTH with password and PING, enough for the probe to log in.
func redis(t *testing.T, password string) (host, port string) {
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
				r := bufio.NewReader(c)
				for {
					var args []string
					head, err := r.ReadString('\n')
					if err != nil {
						return
					}
					n, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(head, "*")))
					for range n {
						if _, err := r.ReadString('\n'); err != nil { // $len
							return
						}
						arg, err := r.ReadString('\n')
						if err != nil {
							return
						}
						args = append(args, strings.TrimSpace(arg))
					}
					reply := "+OK\r\n"
					switch {
					case len(args) > 0 && strings.EqualFold(args[0], "AUTH") && args[len(args)-1] != password:
						reply = "-WRONGPASS invalid username-password pair\r\n"
					case len(args) > 0 && strings.EqualFold(args[0], "PING"):
						reply = "+PONG\r\n"
					}
					if _, err := io.WriteString(c, reply); err != nil {
						return
					}
				}
			}()
		}
	}()
	host, port, _ = net.SplitHostPort(l.Addr().String())
	return host, port
}

// TestProbeReleaseText runs the probe as the chart's preflight hook does: the
// release in an environment variable, the Secret keys its workloads read
// mounted as files, and a report for a person whose exit code stops the
// install when a check fails.
func TestProbeReleaseText(t *testing.T) {
	host, port := redis(t, "s3cret")
	// A port nothing listens on.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closed, _ := net.SplitHostPort(l.Addr().String())
	_ = l.Close()

	for _, tc := range []struct {
		name, release, password string
		fails                   bool
		want                    string
	}{
		{"logs in", hookRelease(host, port), "s3cret", false, net.JoinHostPort(host, port)},
		{"wrong password", hookRelease(host, port), "wrong", true, "Stopped before anything changed"},
		{"refused", hookRelease(host, closed), "s3cret", true, "Stopped before anything changed"},
		{"nothing to check", "", "", false, "Nothing to check"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secrets := t.TempDir()
			if err := os.MkdirAll(filepath.Join(secrets, "external-redis"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(secrets, "external-redis", "REDIS_PASSWORD"), []byte(tc.password), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("NTCTL_RELEASE", tc.release)
			var out bytes.Buffer
			err := runProbe(context.Background(), []string{
				"--release=env:NTCTL_RELEASE", "--report=text", "--timeout=2s", "--secrets-dir=" + secrets,
			}, &out)
			if tc.fails != errors.Is(err, errPreflight) || (!tc.fails && err != nil) {
				t.Fatalf("err = %v\n%s", err, out.String())
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("output lacks %q:\n%s", tc.want, out.String())
			}
			if strings.HasPrefix(strings.TrimSpace(out.String()), "{") {
				t.Errorf("the text report printed JSON:\n%s", out.String())
			}
			if strings.Contains(out.String(), "s3cret") {
				t.Errorf("the report shows the password:\n%s", out.String())
			}
		})
	}
}

func TestProbeReleaseUnset(t *testing.T) {
	if err := os.Unsetenv("NTCTL_PROBE_UNSET"); err != nil {
		t.Fatal(err)
	}
	err := runProbe(context.Background(), []string{"--release=env:NTCTL_PROBE_UNSET", "--report=text"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "NTCTL_PROBE_UNSET is not set") {
		t.Fatalf("err = %v", err)
	}
	err = runProbe(context.Background(), []string{"--addr=127.0.0.1:1", "--report=yaml"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "--report") {
		t.Fatalf("err = %v", err)
	}
}

// A dry run creates no pod, so it names what only the upgrade checks.
func TestPrintUnchecked(t *testing.T) {
	objs, err := manifest.Parse(hookRelease("cache.example.com", "6379"))
	if err != nil {
		t.Fatal(err)
	}
	cs := fake.NewClientset()
	show := func(on bool, objs []manifest.Object) string {
		var out bytes.Buffer
		egressFlags{on: on}.printUnchecked(context.Background(), &out, cs, "nt", objs, "Run `ntctl preflight --for upgrade`.")
		return out.String()
	}
	if got := show(true, objs); !strings.Contains(got, "Not checked") || !strings.Contains(got, "cache.example.com") || !strings.Contains(got, "ntctl preflight --for upgrade") {
		t.Errorf("output = %q", got)
	}
	mail, err := manifest.Parse(`{apiVersion: apps/v1, kind: Deployment, metadata: {name: control-plane-app}, spec: {template: {spec: {containers: [{name: app, env: [
  {name: AUTH_EMAIL_PROVIDER, value: resend}, {name: RESEND_API_KEY, value: x}]}]}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := show(true, mail); !strings.Contains(got, "egress to api.resend.com:443") {
		t.Errorf("the email provider is not named: %q", got)
	}
	if got := show(false, objs) + show(true, nil); got != "" {
		t.Errorf("printed with the check off or nothing to check: %q", got)
	}
	for _, a := range cs.Actions() {
		if a.GetVerb() != "get" && a.GetVerb() != "list" {
			t.Errorf("a dry run did %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
}
