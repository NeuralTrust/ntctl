//go:build e2e

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"

	"github.com/NeuralTrust/ntctl/internal/api"
	"github.com/NeuralTrust/ntctl/internal/helm"
	"github.com/NeuralTrust/ntctl/internal/kube"
)

// datastore runs one container behind a Service of the same name in ns, and
// waits until it is ready.
func datastore(t *testing.T, cs kubernetes.Interface, ns, name, image string, port int32, args []string, env map[string]string) {
	t.Helper()
	ctx := context.Background()
	labels := map[string]string{"app": name}
	var ev []corev1.EnvVar
	for k, v := range env {
		ev = append(ev, corev1.EnvVar{Name: k, Value: v})
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}, Spec: corev1.PodSpec{Containers: []corev1.Container{{
		Name: name, Image: image, Args: args, Env: ev, Ports: []corev1.ContainerPort{{ContainerPort: port}},
		ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(port)}}, PeriodSeconds: 2},
	}}}}
	if _, err := cs.CoreV1().Pods(ns).Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: corev1.ServiceSpec{Selector: labels,
		Ports: []corev1.ServicePort{{Port: port, TargetPort: intstr.FromInt32(port)}}}}
	if _, err := cs.CoreV1().Services(ns).Create(ctx, svc, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		p, err := cs.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
		if err == nil {
			for _, c := range p.Status.Conditions {
				if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
					return
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("%s did not become ready", name)
}

// TestE2EInstallChecksDatastores installs a hybrid data plane on a
// PostgreSQL and a Redis it does not run, in another namespace. With a wrong
// PostgreSQL password the install stops before Helm, names the Secret the
// password came from, and keeps the Secrets; with the right one it installs.
func TestE2EInstallChecksDatastores(t *testing.T) {
	image := os.Getenv("NTCTL_E2E_PROBE_IMAGE")
	if image == "" {
		t.Skip("NTCTL_E2E_PROBE_IMAGE is not set")
	}
	const ns, stores = "ntctl-e2e-ds", "ntctl-e2e-dsext"
	cs := cluster(t, ns)
	cluster(t, stores)
	ctx := context.Background()
	if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: stores}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	datastore(t, cs, stores, "pg", "postgres:16-alpine", 5432, nil, map[string]string{"POSTGRES_USER": "nt", "POSTGRES_PASSWORD": "e2e-pg-password", "POSTGRES_DB": "ntdb"})
	datastore(t, cs, stores, "redis", "redis:7-alpine", 6379, []string{"--requirepass", "e2e-redis-password"}, nil)
	srv := console(t)
	srv.AddInstallToken("nti_e2e-ds-1", api.TrustGate)
	srv.AddInstallToken("nti_e2e-ds-2", api.TrustGate)

	// A workload that reads its datastores as TrustGuard does: settings
	// from the values, the PostgreSQL password from ntctl's Secret, and
	// Redis loaded whole from ntctl's other Secret.
	chart := toyChart(t)
	workload := `apiVersion: apps/v1
kind: Deployment
metadata: {name: uses-datastores, annotations: {domain: {{ .Values.global.domain | quote }}}}
spec:
  replicas: 0
  selector: {matchLabels: {app: uses-datastores}}
  template:
    metadata: {labels: {app: uses-datastores}}
    spec:
      containers:
        - name: app
          image: registry.example.com/trustguard:v1
          envFrom: [{secretRef: {name: {{ .Values.global.redis.existingSecret.name }}}}]
          env:
            - {name: DB_HOST, value: {{ .Values.global.postgresql.host | quote }}}
            - {name: DB_PORT, value: {{ .Values.global.postgresql.port | quote }}}
            - {name: DB_USER, value: {{ .Values.global.postgresql.user | quote }}}
            - {name: DB_NAME, value: {{ .Values.global.postgresql.database | quote }}}
            - {name: DB_SSL_MODE, value: {{ .Values.global.postgresql.sslMode | quote }}}
            - name: DB_PASSWORD
              valueFrom: {secretKeyRef: {name: {{ .Values.global.postgresql.passwordSecret.name }}, key: {{ .Values.global.postgresql.passwordSecret.key }}}}
`
	if err := os.WriteFile(filepath.Join(chart, "templates", "workload.yaml"), []byte(workload), 0o600); err != nil {
		t.Fatal(err)
	}
	host := func(svc string) string { return fmt.Sprintf("%s.%s.svc.cluster.local", svc, stores) }
	t.Setenv("NT_REDIS_URL", "redis://:e2e-redis-password@"+host("redis")+":6379")
	dir := t.TempDir()
	cmd := []string{"install", "--yes", "--namespace", ns, "--chart", chart, "--domain", "ds.example.com",
		"--image-registry", "registry.example.com/nt", "--image-registry-node-auth", "--app-url", srv.URL,
		"--save-values", filepath.Join(dir, "values.yaml"), "--timeout", "1m", "--egress-probe-image", image}

	t.Setenv("NT_POSTGRES_URL", "postgres://nt:not-the-password@"+host("pg")+":5432/ntdb?sslmode=disable")
	out := ntctl(t, 3, append(cmd, "--install-token", "nti_e2e-ds-1")...)
	for _, want := range []string{"NT-PF-014", "auth: FATAL: password authentication failed for user \"nt\" (SQLSTATE 28P01)",
		"(password from Secret external-postgresql, key POSTGRES_PASSWORD)", "pods cannot use 1 of the 2 datastores", "Nothing was installed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, secret := range []string{"not-the-password", "e2e-redis-password", "e2e-pg-password"} {
		if strings.Contains(out, secret) {
			t.Errorf("a password is in the output:\n%s", out)
		}
	}
	if cfg, err := (kube.Options{Kubeconfig: os.Getenv("NTCTL_E2E_KUBECONFIG"), Namespace: ns}).Helm(); err != nil {
		t.Fatal(err)
	} else if rel, err := helm.Current(cfg, "neuraltrust-platform"); err != nil || rel != nil {
		t.Fatalf("a failed datastore check installed the release: %v", err)
	}
	if got := secretValue(t, cs, ns, "external-postgresql", "POSTGRES_PASSWORD"); got != "not-the-password" {
		t.Fatalf("the Secret was not kept: %q", got)
	}
	pods, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
	if err != nil || len(pods.Items) != 0 {
		t.Fatalf("the probe left pods behind: %v %v", err, pods)
	}

	t.Setenv("NT_POSTGRES_URL", "postgres://nt:e2e-pg-password@"+host("pg")+":5432/ntdb?sslmode=disable")
	out = ntctl(t, 0, append(cmd, "--install-token", "nti_e2e-ds-2", "--replace-secrets")...)
	if !strings.Contains(out, "pods reach and log in to the release's datastores: PostgreSQL nt@"+host("pg")+":5432/ntdb, Redis "+host("redis")+":6379") {
		t.Errorf("the datastore check did not pass:\n%s", out)
	}

	// The password changes under a running release: doctor reports it, and
	// upgrade stops before Helm.
	sec, err := cs.CoreV1().Secrets(ns).Get(ctx, "external-postgresql", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sec.Data["POSTGRES_PASSWORD"] = []byte("rotated-elsewhere")
	if _, err := cs.CoreV1().Secrets(ns).Update(ctx, sec, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	out = ntctl(t, 3, "doctor", "--namespace", ns, "--egress-probe-image", image)
	if !strings.Contains(out, "NT-PF-014") || !strings.Contains(out, "SQLSTATE 28P01") {
		t.Errorf("doctor did not report the refused login:\n%s", out)
	}
	change := filepath.Join(dir, "change.yaml")
	if err := os.WriteFile(change, []byte("global:\n  domain: ds2.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out = ntctl(t, 3, "upgrade", "--yes", "--namespace", ns, "--chart", chart, "-f", change, "--timeout", "1m", "--egress-probe-image", image)
	for _, want := range []string{"NT-PF-014", "SQLSTATE 28P01", "Nothing was upgraded"} {
		if !strings.Contains(out, want) {
			t.Errorf("upgrade output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "rotated-elsewhere") {
		t.Errorf("a password is in the output:\n%s", out)
	}
	cfg, err := (kube.Options{Kubeconfig: os.Getenv("NTCTL_E2E_KUBECONFIG"), Namespace: ns}).Helm()
	if err != nil {
		t.Fatal(err)
	}
	if rel, err := helm.Current(cfg, "neuraltrust-platform"); err != nil || rel == nil || rel.Version != 1 {
		t.Fatalf("a failed datastore check upgraded the release: %v %v", err, rel)
	}
}
