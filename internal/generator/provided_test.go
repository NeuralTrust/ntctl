package generator

import (
	"context"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

func parse(t *testing.T, s string) []manifest.Object {
	t.Helper()
	objs, err := manifest.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return objs
}

const (
	pgPassword = "GENERATEDPOSTGRESPASSWORD0000001"
	signing    = "GENERATEDSIGNINGSECRET0000000001"
)

// providedRenders is a small install: what its workloads read when the chart
// renders no Secret, and the two renders the values come from.
func providedRenders(t *testing.T) Renders {
	return Renders{
		Reads: parse(t, `
apiVersion: apps/v1
kind: Deployment
metadata: {name: api}
spec:
  template:
    spec:
      imagePullSecrets: [{name: gcr-secret}]
      containers:
        - name: api
          env:
            - {name: A, valueFrom: {secretKeyRef: {name: pg, key: POSTGRES_PASSWORD}}}
            - {name: B, valueFrom: {secretKeyRef: {name: guard, key: SIGNING}}}
            - {name: C, valueFrom: {secretKeyRef: {name: guard, key: CONFIG_SYNC_LKG_KEY}}}
            - {name: D, valueFrom: {secretKeyRef: {name: guard, key: CONFIG_SYNC_TOKEN}}}
            - {name: E, valueFrom: {secretKeyRef: {name: openai-secrets, key: OPENAI_API_KEY}}}
            - {name: F, valueFrom: {secretKeyRef: {name: minted-by-hook, key: PRIVATE_KEY}}}
            - {name: G, valueFrom: {secretKeyRef: {name: rendered-anyway, key: K}}}
            - {name: H, valueFrom: {secretKeyRef: {name: agent, key: UNRENDERED}}}
          envFrom:
            - secretRef: {name: pg}
      volumes:
        - {name: tls, secret: {secretName: configsync-tls}}
        - {name: ca, secret: {secretName: corporate-ca}}
---
apiVersion: v1
kind: Secret
metadata: {name: rendered-anyway}
---
apiVersion: batch/v1
kind: Job
metadata: {name: mint, annotations: {helm.sh/hook: pre-install}}
spec:
  template:
    spec:
      containers: [{name: mint, env: [{name: TARGET, value: minted-by-hook}]}]
`),
		Generated: parse(t, `
apiVersion: v1
kind: Secret
metadata: {name: pg}
stringData:
  POSTGRES_PASSWORD: `+pgPassword+`
  POSTGRES_URL: postgres://nt:`+pgPassword+`@db:5432/nt
---
apiVersion: v1
kind: Secret
metadata: {name: guard}
stringData: {SIGNING: differs-from-the-shared-one}
---
apiVersion: v1
kind: Secret
type: kubernetes.io/tls
metadata: {name: configsync-tls}
data: {tls.crt: `+b64("crt")+`, tls.key: `+b64("key")+`, ca.crt: `+b64("ca")+`}
---
apiVersion: v1
kind: Secret
metadata: {name: nobody-reads-it}
stringData: {X: y}
`),
		Shared: parse(t, `
apiVersion: v1
kind: Secret
metadata: {name: platform-secrets}
stringData: {SIGNING_SHARED: `+signing+`}
`),
		Registry: Registry(`
{{- define "x" -}}
SIGNING_SHARED: {legacyName: guard, legacyKey: SIGNING, generate: random, length: 64, requires: trustguard}
UNRENDERED_SHARED: {legacyName: agent, legacyKey: UNRENDERED, generate: random, length: 32, requires: external}
ADOPTED: {legacyName: agent, legacyKey: ADOPTED, generate: adopt, requires: external}
{{- end -}}`),
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func secretNamed(t *testing.T, p *Provided, name string) Secret {
	t.Helper()
	for _, s := range p.Secrets {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no Secret %s in %+v", name, p.Secrets)
	return Secret{}
}

func TestProvideEveryKeyTheWorkloadsRead(t *testing.T) {
	p, err := Provide(context.Background(), providedRenders(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range p.Secrets {
		names = append(names, s.Name)
	}
	if want := []string{"agent", "configsync-tls", "guard", "pg"}; !reflect.DeepEqual(names, want) {
		t.Errorf("Secrets %v, want %v: none the chart renders, a hook mints or nobody reads", names, want)
	}
	if d := secretNamed(t, p, "pg").Data; d["POSTGRES_PASSWORD"] != pgPassword || !strings.Contains(d["POSTGRES_URL"], pgPassword) {
		t.Errorf("pg = %v; a Secret loaded whole carries every key", d)
	}
	guard := secretNamed(t, p, "guard")
	if guard.Data["SIGNING"] != signing {
		t.Errorf("SIGNING = %q, want the value the services share", guard.Data["SIGNING"])
	}
	if raw, err := base64.StdEncoding.DecodeString(guard.Data["CONFIG_SYNC_LKG_KEY"]); err != nil || len(raw) != 32 {
		t.Errorf("CONFIG_SYNC_LKG_KEY is %d bytes (%v), want an AES-256 key", len(raw), err)
	}
	if n := len(secretNamed(t, p, "agent").Data["UNRENDERED"]); n != 32 {
		t.Errorf("a registered credential no render made has %d characters, want 32", n)
	}
	if tls := secretNamed(t, p, "configsync-tls"); tls.Type != corev1.SecretTypeTLS || tls.Data["ca.crt"] != "ca" {
		t.Errorf("TLS Secret = %+v", tls)
	}
	if want := []string{"guard/CONFIG_SYNC_TOKEN"}; !reflect.DeepEqual(p.Yours, want) {
		t.Errorf("Yours = %v, want %v", p.Yours, want)
	}
	if want := []string{"openai-secrets/OPENAI_API_KEY"}; !reflect.DeepEqual(p.Optional, want) {
		t.Errorf("Optional = %v, want %v", p.Optional, want)
	}
	if want := []string{"corporate-ca", "gcr-secret"}; !reflect.DeepEqual(p.NotIncluded, want) {
		t.Errorf("NotIncluded = %v, want %v", p.NotIncluded, want)
	}
}

func TestProvideTakesSuppliedValues(t *testing.T) {
	r := providedRenders(t)
	r.Supplied = map[string]map[string]string{
		"guard":          {"CONFIG_SYNC_TOKEN": "from-the-console"},
		"pg":             {"POSTGRES_PASSWORD": "p@ss/word"},
		"openai-secrets": {"OPENAI_API_KEY": "sk"},
	}
	p, err := Provide(context.Background(), r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Yours) != 0 || len(p.Optional) != 0 {
		t.Errorf("Yours %v, Optional %v; both were supplied", p.Yours, p.Optional)
	}
	if got := secretNamed(t, p, "pg").Data["POSTGRES_URL"]; got != "postgres://nt:p%40ss%2Fword@db:5432/nt" {
		t.Errorf("POSTGRES_URL = %s; it must carry the supplied password, escaped", got)
	}
	r.Supplied = map[string]map[string]string{"typo": {"K": "v"}}
	if _, err := Provide(context.Background(), r, nil); err == nil || !strings.Contains(err.Error(), "typo/K") {
		t.Errorf("err = %v; a value for a Secret nothing reads is a mistake", err)
	}
}

// What the namespace holds stands, and what is generated next to it must fit.
func TestProvideFollowsTheNamespace(t *testing.T) {
	live := func(_ context.Context, name string) (*corev1.Secret, error) {
		if name != "pg" {
			return nil, nil
		}
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "pg"}, Data: map[string][]byte{"POSTGRES_PASSWORD": []byte("in-use")}}, nil
	}
	p, err := Provide(context.Background(), providedRenders(t), live)
	if err != nil {
		t.Fatal(err)
	}
	pg := secretNamed(t, p, "pg")
	if pg.Data["POSTGRES_PASSWORD"] != "in-use" || pg.Data["POSTGRES_URL"] != "postgres://nt:in-use@db:5432/nt" {
		t.Errorf("pg = %v; the password in use must stand, in the URL too", pg.Data)
	}
	if !reflect.DeepEqual(pg.Live, []string{"POSTGRES_PASSWORD"}) || pg.Owner != External {
		t.Errorf("Live = %v, Owner = %s", pg.Live, pg.Owner)
	}
}
