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
	if r := Egress([]probe.Result{ok}, nil); r.Severity != OK || r.Code != EgressCode || !strings.Contains(r.Message, "a.example.com:443") {
		t.Errorf("all reached: %+v", r)
	}

	r := Egress([]probe.Result{ok,
		{Addr: "b.example.com:443", Step: probe.StepTLS, Error: "x509: certificate signed by unknown authority"},
		{Addr: "c.example.com:443", Step: probe.StepProxyAuth, Proxy: "http://user@proxy:3128", Error: "proxy http://user@proxy:3128 refuses the credentials in the proxy URL"},
	}, nil)
	if r.Severity != Fail || !strings.Contains(r.Message, "2 of the 3 endpoints") || len(r.Detail) != 2 {
		t.Fatalf("failures: %+v", r)
	}
	if !strings.Contains(r.Fix, "caSecretName") || !strings.Contains(r.Fix, "user:password@") || strings.Contains(r.Fix, "DNS") {
		t.Errorf("fix names the wrong steps: %s", r.Fix)
	}
	if strings.Count(r.Detail[1], "http://user@proxy:3128") != 1 {
		t.Errorf("proxy named twice or not at all: %s", r.Detail[1])
	}

	if r := Egress(nil, fmt.Errorf("%w: img: ImagePullBackOff", probe.ErrNoImage)); r.Severity != Warn || !strings.Contains(r.Fix, "--egress-probe-image") {
		t.Errorf("no image: %+v", r)
	}
	if r := Egress(nil, errors.New("pods is forbidden")); r.Severity != Warn || !strings.Contains(r.Message, "forbidden") {
		t.Errorf("not run: %+v", r)
	}
}
