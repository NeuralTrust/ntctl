package preflight

import (
	"context"
	"errors"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

func TestEmail(t *testing.T) {
	refs := func(keys ...string) (out []manifest.SecretRef) {
		for _, k := range keys {
			out = append(out, manifest.SecretRef{Name: "email-credentials", Key: k})
		}
		return out
	}
	resend := &manifest.Email{Provider: "resend", Secrets: refs("RESEND_API_KEY")}
	ses := &manifest.Email{Provider: "ses", Secrets: refs("SES_ACCESS_KEY_ID", "SES_SECRET_ACCESS_KEY")}
	for _, c := range []struct {
		name    string
		email   *manifest.Email
		secrets map[string][]string
		create  map[string][]string
		// want are parts of the warning; none means no warning.
		want []string
	}{
		{"no console", nil, nil, nil, nil},
		{"no Secret named", &manifest.Email{Provider: "resend"}, nil, nil, nil},
		{"there", resend, map[string][]string{"email-credentials": {"RESEND_API_KEY"}}, nil, nil},
		{"created by install", resend, nil, map[string][]string{"email-credentials": {"RESEND_API_KEY"}}, nil},
		{"missing", resend, nil, nil, []string{"email-credentials is not in namespace nt", "sends no email",
			"kubectl -n nt create secret generic email-credentials --from-literal=RESEND_API_KEY='<RESEND_API_KEY>'"}},
		{"key missing", resend, map[string][]string{"email-credentials": {"api-key"}}, nil, []string{"has no key RESEND_API_KEY",
			`kubectl -n nt patch secret email-credentials --type merge -p '{"stringData":{"RESEND_API_KEY":"<RESEND_API_KEY>"}}'`}},
		{"SES", ses, nil, nil, []string{"IAM role", "--from-literal=SES_ACCESS_KEY_ID='<SES_ACCESS_KEY_ID>' --from-literal=SES_SECRET_ACCESS_KEY='<SES_SECRET_ACCESS_KEY>'"}},
		{"SES, one key missing", ses, map[string][]string{"email-credentials": {"SES_ACCESS_KEY_ID"}}, nil, []string{"has no key SES_SECRET_ACCESS_KEY,",
			`{"stringData":{"SES_SECRET_ACCESS_KEY":"<SES_SECRET_ACCESS_KEY>"}}`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, ok, err := email(context.Background(), Input{Namespace: "nt", Needs: manifest.Needs{Email: c.email}, Secrets: lookup(c.secrets), WillCreate: c.create})
			if err != nil {
				t.Fatal(err)
			}
			if ok != (len(c.want) > 0) {
				t.Fatalf("warned = %v: %+v", ok, r)
			}
			if ok && (r.Severity != Warn || r.Code != EmailCode) {
				t.Errorf("%+v", r)
			}
			for _, w := range c.want {
				if !strings.Contains(r.Message+"\n"+r.Fix, w) {
					t.Errorf("warning lacks %q:\n%s\n%s", w, r.Message, r.Fix)
				}
			}
		})
	}

	// A Secret ntctl may not read says nothing; any other error is one.
	in := Input{Namespace: "nt", Needs: manifest.Needs{Email: resend}}
	in.Secrets = func(context.Context, string) ([]string, bool, error) {
		return nil, false, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "email-credentials", nil)
	}
	if r, ok, err := email(context.Background(), in); ok || err != nil {
		t.Errorf("forbidden: %+v, %v", r, err)
	}
	in.Secrets = func(context.Context, string) ([]string, bool, error) { return nil, false, errors.New("timeout") }
	if _, _, err := email(context.Background(), in); err == nil {
		t.Error("an unreadable Secret is not reported")
	}
}
