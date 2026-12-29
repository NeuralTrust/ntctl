package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	rcommon "helm.sh/helm/v4/pkg/release/common"
	release "helm.sh/helm/v4/pkg/release/v1"

	"github.com/NeuralTrust/ntctl/internal/gatewayapi/gatewayapitest"
	"github.com/NeuralTrust/ntctl/internal/preflight"
)

const ns = "neuraltrust"

// TestNoSecretLeaks seeds an install with fake secrets everywhere one can
// hide and checks none reaches the bundle, while what support needs stays.
func TestNoSecretLeaks(t *testing.T) {
	cs := fake.NewClientset(
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "external-postgresql", Namespace: ns}, Data: map[string][]byte{
			"POSTGRES_PASSWORD": []byte("CANARY-pg-password"),
			"POSTGRES_USER":     []byte("neuraltrust"),
			"ODDLY_NAMED":       []byte("CANARYx9f3k2m8q7w1z5r4t6"),
		}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "agentgateway-config-sync", Namespace: ns}, Data: map[string][]byte{
			"CONFIG_SYNC_TOKEN": []byte("CANARY-config-sync"),
		}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "proxy-config", Namespace: ns}, Data: map[string]string{
			"config.yaml":    "upstream: https://api.example.com\napi_key: CANARY-in-config\n",
			"DATABASE_URL":   "postgres://nt:CANARY-in-url@db:5432/nt",
			"COPIED_FROM_PG": "CANARYx9f3k2m8q7w1z5r4t6",
		}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "proxy", Namespace: ns}, Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Env: []corev1.EnvVar{
				{Name: "REDIS_PASSWORD", Value: "CANARY-env"},
				{Name: "LOG_LEVEL", Value: "info"},
			}}}}},
		}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "proxy-1", Namespace: ns}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "app", RestartCount: 2}}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}},
	)
	rel := &release.Release{
		Name: "neuraltrust-platform", Version: 2, Namespace: ns,
		Chart: &chartv2.Chart{Metadata: &chartv2.Metadata{Version: "3.0.2"}},
		Info:  &release.Info{Status: rcommon.StatusDeployed},
		Config: map[string]any{
			"global":       map[string]any{"domain": "platform.example.com", "postgresql": map[string]any{"host": "db", "password": "CANARY-values"}},
			"agentgateway": map[string]any{"configSync": map[string]any{"token": "CANARY-values-token"}},
		},
		Manifest: "---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: platform-secrets\nstringData:\n  SIGNING_KEY: CANARY-manifest\n" +
			"---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  JWT: " + "eyJ" + "hbGciOiJIUzI1NiJ9.eyJDQU5BUlkiOjF9.Q0FOQVJZc2ln\n",
	}
	findings := []preflight.Result{{Code: "NT-DR-012", Check: "crashing", Severity: preflight.Fail, Message: "proxy keeps crashing",
		Detail: []string{"connecting with token=CANARY-detail"}}}

	var buf bytes.Buffer
	sum, err := Write(context.Background(), &buf, Input{
		Clientset: cs, Namespace: ns, Release: "neuraltrust-platform", Current: rel, History: []*release.Release{rel},
		Findings: findings, Versions: map[string]string{"ntctl": "test"}, Now: time.Unix(0, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	files := untar(t, &buf)
	if sum.Files != len(files) {
		t.Errorf("summary says %d files, archive has %d", sum.Files, len(files))
	}
	for name, body := range files {
		if strings.Contains(body, "CANARY") {
			t.Errorf("%s leaks a secret:\n%s", name, body)
		}
	}
	// What support needs is still there.
	for name, want := range map[string]string{
		"secrets.yaml":                  "CONFIG_SYNC_TOKEN",
		"release/values.yaml":           "platform.example.com",
		"release/manifest.yaml":         "SIGNING_KEY",
		"resources/configmaps.yaml":     "upstream: https://api.example.com",
		"resources/deployments.yaml":    "LOG_LEVEL",
		"logs/proxy-1/app.log":          "fake logs",
		"logs/proxy-1/app.previous.log": "fake logs",
		"nodes.yaml":                    "node-1",
		"README.md":                     "What was removed",
		"doctor.txt":                    "proxy keeps crashing",
		"versions.yaml":                 "ntctl: test",
	} {
		if !strings.Contains(files[name], want) {
			t.Errorf("%s should contain %q:\n%s", name, want, files[name])
		}
	}
	// The README is ntctl's own text: written as is, not run through redaction,
	// which would mask its prose ("secrets.yaml: Secret names").
	want := readme(Input{Namespace: ns, Release: "neuraltrust-platform", Now: time.Unix(0, 0)})
	if files["README.md"] != want {
		t.Errorf("README.md was altered:\ngot:\n%s\nwant:\n%s", files["README.md"], want)
	}
	// A plain user name stored in a Secret must not be masked everywhere.
	if !strings.Contains(files["resources/deployments.yaml"], "namespace: neuraltrust") {
		t.Error("the namespace name was masked because it equals a non-secret Secret value")
	}
}

// genTLS returns a PEM certificate and its PEM private key, generated for the
// test so no real key material is ever checked in.
func genTLS(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test.example.com"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(0, 0).Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// pemBody returns the base64 body lines of a PEM block, without the BEGIN
// and END lines.
func pemBody(p []byte) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(p)), "\n") {
		if !strings.HasPrefix(l, "-----") {
			out = append(out, l)
		}
	}
	return out
}

// TestPEMKeysNeverLeak stores generated keys under key names that are not
// sensitive (tls.key, ca.key) and echoes them where the text redaction alone
// cannot see them: base64-encoded, without the BEGIN and END lines, and as a
// single re-wrapped line. No part of the key may reach the bundle; the
// certificate, which is public, stays.
func TestPEMKeysNeverLeak(t *testing.T) {
	certPEM, keyPEM := genTLS(t)
	_, caKeyPEM := genTLS(t)
	body := pemBody(keyPEM)
	caBody := pemBody(caKeyPEM)
	cs := fake.NewClientset(
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "console-tls", Namespace: ns}, Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": certPEM, "tls.key": keyPEM}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "internal-ca", Namespace: ns},
			Data: map[string][]byte{"ca.crt": certPEM, "ca.key": caKeyPEM}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "echoes", Namespace: ns}, Data: map[string]string{
			"client-key-data": base64.StdEncoding.EncodeToString(keyPEM),
			"key-body":        strings.Join(body, "\n"),
			"key-one-line":    strings.Join(caBody, ""),
			"ca.crt":          string(certPEM),
		}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "proxy", Namespace: ns}, Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Env: []corev1.EnvVar{
				{Name: "TLS_KEY_LINE", Value: body[0]},
			}}}}},
		}},
	)
	var buf bytes.Buffer
	if _, err := Write(context.Background(), &buf, Input{
		Clientset: cs, Namespace: ns, Release: "neuraltrust-platform", Now: time.Unix(0, 0),
	}); err != nil {
		t.Fatal(err)
	}
	files := untar(t, &buf)
	for name, got := range files {
		for _, l := range append(append([]string{}, body...), caBody...) {
			// The last body line of a P-256 key is long enough to be masked on
			// its own; anything shorter is covered by the whole-body masks.
			if len(l) >= minPEMLine && strings.Contains(got, l) {
				t.Errorf("%s leaks a private key line %q:\n%s", name, l, got)
			}
		}
		if strings.Contains(got, base64.StdEncoding.EncodeToString(keyPEM)[:40]) {
			t.Errorf("%s leaks the base64-encoded private key:\n%s", name, got)
		}
	}
	// The certificate is public and support needs it to diagnose TLS.
	if certLine := pemBody(certPEM)[0]; !strings.Contains(files["resources/configmaps.yaml"], certLine) {
		t.Errorf("the certificate was masked:\n%s", files["resources/configmaps.yaml"])
	}
	if !strings.Contains(files["secrets.yaml"], "tls.key") {
		t.Errorf("secrets.yaml should still list the key names:\n%s", files["secrets.yaml"])
	}
}

// A base64 value can spell a sensitive word before its padding, so the text
// redaction reads "…pwd…=" as an assignment and masks only the last character.
// The value must be masked whole all the same.
func TestKnownValueThatLooksLikeAnAssignment(t *testing.T) {
	const value = "c2FtcGxlpwdX0xMjM0NTY3ODkwQg=="
	cs := fake.NewClientset(
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: ns}, Data: map[string][]byte{"password": []byte(value)}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "echo", Namespace: ns}, Data: map[string]string{"data": value}},
	)
	var buf bytes.Buffer
	if _, err := Write(context.Background(), &buf, Input{Clientset: cs, Namespace: ns, Release: "neuraltrust-platform", Now: time.Unix(0, 0)}); err != nil {
		t.Fatal(err)
	}
	for name, got := range untar(t, &buf) {
		if strings.Contains(got, value[:20]) {
			t.Errorf("%s leaks a Secret value:\n%s", name, got)
		}
	}
}

func TestPEMKeyMaterial(t *testing.T) {
	certPEM, keyPEM := genTLS(t)
	if got := pemKeyMaterial(certPEM); got != nil {
		t.Errorf("a certificate alone has no key material, got %d values", len(got))
	}
	if got := pemKeyMaterial([]byte("not a key")); got != nil {
		t.Errorf("plain text has no key material, got %d values", len(got))
	}
	got := pemKeyMaterial(append(append([]byte{}, certPEM...), keyPEM...))
	joined := string(bytes.Join(got, []byte("\x00")))
	for _, l := range pemBody(certPEM) {
		for _, v := range got {
			if string(v) == l {
				t.Errorf("a certificate line in a combined value was masked on its own: %q", l)
			}
		}
	}
	if !strings.Contains(joined, strings.Join(pemBody(keyPEM), "")) {
		t.Error("the joined key body is missing")
	}
}

func untar(t *testing.T, r io.Reader) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(r)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = string(b)
	}
}

func TestGatewayResources(t *testing.T) {
	parent := map[string]any{"name": "shared", "namespace": "gateway-system"}
	dyn := gatewayapitest.Client(
		gatewayapitest.Gateway("gateway-system", "shared", "192.0.2.10", gatewayapitest.Listener("https", 443, map[string]any{"from": "All"})),
		gatewayapitest.Route(ns, "agentgateway-gateway", []string{"gateway.example.com"}, []map[string]any{parent}, nil),
	)
	var buf bytes.Buffer
	if _, err := Write(context.Background(), &buf, Input{
		Clientset: fake.NewClientset(), Dynamic: dyn, Namespace: ns, Release: "neuraltrust-platform", Now: time.Unix(0, 0),
	}); err != nil {
		t.Fatal(err)
	}
	files := untar(t, &buf)
	if !strings.Contains(files["resources/httproutes.yaml"], "gateway.example.com") {
		t.Errorf("httproutes.yaml:\n%s", files["resources/httproutes.yaml"])
	}
	if !strings.Contains(files["resources/gateways.yaml"], "192.0.2.10") {
		t.Errorf("gateways.yaml should hold the parent Gateway:\n%s", files["resources/gateways.yaml"])
	}
}
