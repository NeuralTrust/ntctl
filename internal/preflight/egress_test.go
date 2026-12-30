package preflight

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/NeuralTrust/ntctl/internal/probe"
)

func TestEgress(t *testing.T) {
	ok := probe.Result{Addr: "a.example.com:443", Step: probe.StepOK}
	if r := Egress([]probe.Result{ok}, nil, nil, nil); r.Severity != OK || r.Code != EgressCode || !strings.Contains(r.Message, "a.example.com:443") {
		t.Errorf("all reached: %+v", r)
	}

	r := Egress([]probe.Result{ok,
		{Addr: "b.example.com:443", Step: probe.StepTLS, Error: "x509: certificate signed by unknown authority"},
		{Addr: "c.example.com:443", Step: probe.StepProxyAuth, Proxy: "http://user@proxy:3128", Error: "proxy http://user@proxy:3128 refuses the credentials in the proxy URL"},
	}, nil, nil, nil)
	if r.Severity != Fail || !strings.Contains(r.Message, "2 of the 3 endpoints") || len(r.Detail) != 2 {
		t.Fatalf("failures: %+v", r)
	}
	if !strings.Contains(r.Fix, "caSecretName") || !strings.Contains(r.Fix, "user:password@") || strings.Contains(r.Fix, "DNS") {
		t.Errorf("fix names the wrong steps: %s", r.Fix)
	}
	if strings.Count(r.Detail[1], "http://user@proxy:3128") != 1 {
		t.Errorf("proxy named twice or not at all: %s", r.Detail[1])
	}

	if r := Egress(nil, nil, nil, fmt.Errorf("%w: img: ImagePullBackOff", probe.ErrNoImage)); r.Severity != Warn || !strings.Contains(r.Fix, "--egress-probe-image") {
		t.Errorf("no image: %+v", r)
	}
	if r := Egress(nil, nil, nil, errors.New("pods is forbidden")); r.Severity != Warn || !strings.Contains(r.Message, "forbidden") {
		t.Errorf("not run: %+v", r)
	}
}

func TestEgressSupportTelemetry(t *testing.T) {
	support := []string{"databridge.neuraltrust.ai:443", "telemetry.neuraltrust.ai:443"}
	ok := probe.Result{Addr: support[0], Step: probe.StepOK}
	blocked := probe.Result{Addr: support[1], Step: probe.StepTCP, Error: "i/o timeout"}
	required := probe.Result{Addr: "a.example.com:443", Step: probe.StepTCP, Error: "i/o timeout"}

	r := Egress([]probe.Result{ok, blocked}, support, nil, nil)
	if r.Severity != Warn || !strings.Contains(r.Message, "only support telemetry") || !strings.Contains(r.Detail[0], "(support telemetry only)") || r.Fix == "" {
		t.Errorf("only support telemetry blocked: %+v", r)
	}
	for _, rs := range [][]probe.Result{{required, blocked}, {blocked, required}} {
		r := Egress(rs, support, nil, nil)
		if r.Severity != Fail || strings.Contains(r.Message, "only support telemetry") || strings.Count(strings.Join(r.Detail, "\n"), "(support telemetry only)") != 1 {
			t.Errorf("a required endpoint blocked too: %+v", r)
		}
	}
	if r := Egress([]probe.Result{ok}, support, nil, nil); r.Severity != OK {
		t.Errorf("all reached: %+v", r)
	}
}

func TestEgressEmail(t *testing.T) {
	support := []string{"telemetry.neuraltrust.ai:443"}
	required := probe.Result{Addr: "a.example.com:443", Step: probe.StepTCP, Error: "i/o timeout"}
	telemetry := probe.Result{Addr: support[0], Step: probe.StepTCP, Error: "i/o timeout"}
	mail := func(addr, step string) probe.Result { return probe.Result{Addr: addr, Step: step, Error: "failed"} }
	const starttls, direct = "global.email.smtp.secure to false", "does not go through global.proxy"
	for _, c := range []struct {
		name          string
		addr          string
		rs            []probe.Result
		severity      Severity
		message       string
		fix, otherFix []string
	}{
		{"resend", "api.resend.com:443", []probe.Result{mail("api.resend.com:443", probe.StepTCP)}, Warn, "only email uses it", nil, []string{starttls, direct}},
		{"STARTTLS server dialed with TLS", "smtps://m.example.com:587", []probe.Result{{Addr: "smtps://m.example.com:587", Step: probe.StepTLS, Error: "tls: first record " + probe.NotTLS}}, Warn, "only email uses it", []string{starttls, direct}, []string{"CA bundle"}},
		{"SMTP server with a private CA", "smtps://m.example.com:465", []probe.Result{mail("smtps://m.example.com:465", probe.StepTLS)}, Warn, "only email uses it", []string{"CA bundle", direct}, []string{starttls}},
		{"SMTP blocked", "smtp://m.example.com:587", []probe.Result{mail("smtp://m.example.com:587", probe.StepTCP)}, Warn, "only email uses it", []string{direct}, []string{starttls}},
		{"support telemetry too", "api.resend.com:443", []probe.Result{telemetry, mail("api.resend.com:443", probe.StepTCP)}, Warn, "only support telemetry and email use them", nil, nil},
		{"a required endpoint too", "api.resend.com:443", []probe.Result{mail("api.resend.com:443", probe.StepTCP), required}, Fail, "2 of the 2 endpoints", nil, nil},
		{"reached", "api.resend.com:443", []probe.Result{{Addr: "api.resend.com:443", Step: probe.StepOK}}, OK, "api.resend.com:443", nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := Egress(c.rs, support, []string{c.addr}, nil)
			if r.Severity != c.severity || !strings.Contains(r.Message, c.message) {
				t.Errorf("%+v", r)
			}
			if c.severity != OK && strings.Count(strings.Join(r.Detail, "\n"), "(email only)") != 1 {
				t.Errorf("detail = %q", r.Detail)
			}
			for _, f := range c.fix {
				if !strings.Contains(r.Fix, f) {
					t.Errorf("fix lacks %q: %s", f, r.Fix)
				}
			}
			for _, f := range c.otherFix {
				if strings.Contains(r.Fix, f) {
					t.Errorf("fix should not say %q: %s", f, r.Fix)
				}
			}
		})
	}
}
