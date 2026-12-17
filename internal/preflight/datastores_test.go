package preflight

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/NeuralTrust/ntctl/internal/probe"
)

func TestDatastoresOK(t *testing.T) {
	r := Datastores([]probe.Result{
		{Kind: probe.Postgres, Addr: "pg.example.com:5432", User: "nt", Database: "ntdb", Step: probe.StepOK},
		{Kind: probe.Redis, Addr: "redis.example.com:6379", Step: probe.StepOK, Note: "login not checked: the workloads log in with a gcp IAM token, which only their identity can mint"},
	}, []string{"Redis (host from Secret x): its host comes from the Secret x, which is not in the namespace yet"}, nil)
	if r.Severity != OK || r.Code != DatastoresCode {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.Message, "PostgreSQL nt@pg.example.com:5432/ntdb, Redis redis.example.com:6379") {
		t.Errorf("message %q", r.Message)
	}
	if len(r.Detail) != 2 || !strings.Contains(r.Detail[0], "gcp IAM") || !strings.HasPrefix(r.Detail[1], "not checked: ") {
		t.Errorf("what was not checked is said: %v", r.Detail)
	}
}

func TestDatastoresFail(t *testing.T) {
	r := Datastores([]probe.Result{
		{Kind: probe.Postgres, Addr: "pg.example.com:5432", User: "nt", Database: "ntdb", Step: probe.StepAuth,
			Error: `FATAL: password authentication failed for user "nt" (SQLSTATE 28P01)`, Credential: "Secret external-postgresql, key POSTGRES_PASSWORD",
			By: []string{"Deployment/agentgateway-proxy"}},
		{Kind: probe.Redis, Addr: "redis.example.com:6379", Step: probe.StepTLS, Error: "the server closed the connection (EOF): it may accept TLS only, and these workloads do not use TLS"},
		{Kind: probe.Redis, Addr: "redis.example.com:6379", Step: probe.StepOK},
	}, nil, nil)
	if r.Severity != Fail || r.Message != "pods cannot use 2 of the 3 datastores the release connects to" {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.Detail[0], "(password from Secret external-postgresql, key POSTGRES_PASSWORD) [used by Deployment/agentgateway-proxy]") {
		t.Errorf("detail %q", r.Detail[0])
	}
	// Fixes follow the steps' order: TLS before the login.
	if tls, auth := strings.Index(r.Fix, "global.redis.tls"), strings.Index(r.Fix, "refuses the login"); tls < 0 || auth < 0 || tls > auth {
		t.Errorf("fix %q", r.Fix)
	}
}

func TestDatastoresNotRun(t *testing.T) {
	r := Datastores(nil, nil, fmt.Errorf("%w: x", probe.ErrNoImage))
	if r.Severity != Warn || !strings.Contains(r.Fix, "--egress-probe-image") {
		t.Fatalf("%+v", r)
	}
	r = Datastores(nil, nil, errors.New("pods is forbidden"))
	if r.Severity != Warn || !strings.Contains(r.Fix, "permission to create pods") {
		t.Fatalf("%+v", r)
	}
}

func TestDatastoreFixForEveryStep(t *testing.T) {
	for _, s := range datastoreOrder {
		if datastoreFix[s] == "" {
			t.Errorf("no fix for %s", s)
		}
	}
}
