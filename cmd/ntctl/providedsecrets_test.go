package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/NeuralTrust/ntctl/internal/generator"
)

func TestSuppliedSecrets(t *testing.T) {
	read := func(p string) ([]byte, error) { return []byte("from " + p + "\n"), nil }
	got, err := suppliedSecrets([]string{"admin/EMAIL=a@example.com", "admin/PASSWORD=@pw.txt", "tls/ca.crt=x=y"}, read)
	if err != nil {
		t.Fatal(err)
	}
	if got["admin"]["EMAIL"] != "a@example.com" || got["admin"]["PASSWORD"] != "from pw.txt" || got["tls"]["ca.crt"] != "x=y" {
		t.Errorf("got %v", got)
	}
	for _, bad := range []string{"admin", "admin=x", "admin/=x", "/K=x", "admin/K="} {
		if _, err := suppliedSecrets([]string{bad}, read); err == nil || strings.Contains(err.Error(), "=x") {
			t.Errorf("%q: err = %v; it must be refused without showing the value", bad, err)
		}
	}
}

func TestCreateProvided(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewClientset(
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "pg", Namespace: "nt"}, Data: map[string][]byte{"PASSWORD": []byte("in-use")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tls", Namespace: "nt"}, Data: map[string][]byte{"tls.crt": []byte("c")}})
	p := &generator.Provided{
		Secrets: []generator.Secret{
			{Name: "guard", Type: corev1.SecretTypeOpaque, Owner: generator.Absent, Data: map[string]string{"SIGNING": "s"}},
			{Name: "pg", Type: corev1.SecretTypeOpaque, Owner: generator.External, Data: map[string]string{"PASSWORD": "would-differ", "URL": "u"}},
			{Name: "tls", Type: corev1.SecretTypeTLS, Owner: generator.External, Data: map[string]string{"tls.crt": "c"}, Missing: []string{"tls.key"}},
		},
		Yours: []string{"guard/CONFIG_SYNC_TOKEN"}, Optional: []string{"openai-secrets/OPENAI_API_KEY"}, NotIncluded: []string{"gcr-secret"},
	}
	var out bytes.Buffer
	err := createProvided(ctx, &out, cs, "nt", p)
	if err == nil || !strings.Contains(err.Error(), "guard/CONFIG_SYNC_TOKEN") || !strings.Contains(err.Error(), "tls") {
		t.Errorf("err = %v; it must name what is still missing", err)
	}
	pg, _ := cs.CoreV1().Secrets("nt").Get(ctx, "pg", metav1.GetOptions{})
	if string(pg.Data["PASSWORD"]) != "in-use" || string(pg.Data["URL"]) != "u" {
		t.Errorf("pg = %v; a value in use must stay", pg.Data)
	}
	guard, err := cs.CoreV1().Secrets("nt").Get(ctx, "guard", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if generator.Owns(guard) {
		t.Errorf("the operator's Secret is marked as the generator's: %+v", guard.ObjectMeta)
	}
	if tls, _ := cs.CoreV1().Secrets("nt").Get(ctx, "tls", metav1.GetOptions{}); len(tls.Data) != 1 {
		t.Errorf("a certificate was patched together: %v", tls.Data)
	}
	for _, want := range []string{"Secret guard: created with 1 keys", "Secret pg: added URL", "openai-secrets/OPENAI_API_KEY", "gcr-secret"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "in-use") {
		t.Errorf("output shows a credential:\n%s", out.String())
	}
}

func TestPrintProvided(t *testing.T) {
	p := &generator.Provided{Secrets: []generator.Secret{
		{Name: "pg", Type: corev1.SecretTypeOpaque, Owner: generator.External, Data: map[string]string{"PASSWORD": "in-use"}}},
		Yours: []string{"guard/TOKEN"}, NotIncluded: []string{"gcr-secret"}}
	var out bytes.Buffer
	err := printProvided(&out, p, "nt", "yaml")
	if err == nil || !strings.Contains(err.Error(), "--secret guard/TOKEN=") {
		t.Errorf("err = %v; it must say how to supply the missing key", err)
	}
	for _, want := range []string{"Real credentials", "PASSWORD: in-use", "namespace: nt", "# Not included: gcr-secret"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("yaml lacks %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	p.Yours = nil
	if err := printProvided(&out, p, "nt", "json"); err != nil || strings.Contains(out.String(), "#") {
		t.Errorf("json (%v) = %s", err, out.String())
	}
}
