//go:build e2e

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"helm.sh/helm/v4/pkg/action"
	hkube "helm.sh/helm/v4/pkg/kube"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/NeuralTrust/ntctl/internal/chart"
	"github.com/NeuralTrust/ntctl/internal/helm"
	"github.com/NeuralTrust/ntctl/internal/kube"
)

// keptChart is a chart whose workload mounts a volume claim the chart keeps
// (helm.sh/resource-policy: keep), as the bundled PostgreSQL does, or, with
// volume false, the same workload without it. level is the ConfigMap's
// value, and its checksum is on the pod template.
func keptChart(t *testing.T, version, level string, volume bool) string {
	t.Helper()
	dir := t.TempDir()
	mount, claim := "", ""
	if volume {
		mount = `
        volumeMounts:
        - {name: data, mountPath: /data}
      volumes:
      - name: data
        persistentVolumeClaim: {claimName: data-kept}`
		claim = `
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data-kept
  annotations:
    helm.sh/resource-policy: keep
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests: {storage: 16Mi}`
	}
	files := map[string]string{
		"Chart.yaml": "apiVersion: v2\nname: neuraltrust-platform\nversion: " + version + "\n",
		"templates/config.yaml": `apiVersion: v1
kind: ConfigMap
metadata:
  name: kept
data:
  level: ` + level + `
  domain: {{ .Values.global.domain | quote }}`,
		"templates/app.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: kept
spec:
  replicas: 1
  selector:
    matchLabels: {app: kept}
  template:
    metadata:
      labels: {app: kept}
      annotations:
        checksum/config: {{ include (print $.Template.BasePath "/config.yaml") . | sha256sum }}
    spec:
      containers:
      - name: pause
        image: registry.k8s.io/pause:3.10` + mount + claim + "\n",
	}
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestE2EUpgradeAfterAHelmCLIConflict reproduces AUT-1177 and AUT-1205: the
// helm CLI's upgrade of an ntctl install is refused on ntctl's fields and
// leaves a failed revision; doctor says why, the preview still shows every
// change (a checksum-only rollout included) against what runs, the upgrade
// applies it, and the claim it stops managing is listed for deletion.
func TestE2EUpgradeAfterAHelmCLIConflict(t *testing.T) {
	const ns = "ntctl-e2e-conflict"
	cs := cluster(t, ns)
	t.Setenv("NTCTL_CONFIG_DIR", t.TempDir())
	ctx := context.Background()
	k := kube.Options{Kubeconfig: os.Getenv("NTCTL_E2E_KUBECONFIG"), Namespace: ns}
	cfg, err := k.Helm()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cs.CoreV1().PersistentVolumeClaims(ns).Delete(context.Background(), "data-kept", metav1.DeleteOptions{})
	})
	vals := map[string]any{"global": map[string]any{"domain": "conflict.example.com"}}
	v1, err := chart.Load(k.Settings(), chart.Source{Path: keptChart(t, "3.0.0", "info", true)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := helm.Install(ctx, cfg, v1, vals, "neuraltrust-platform", ns, 2*time.Minute, nil); err != nil {
		t.Fatalf("install: %v", err)
	}

	// The helm CLI, applying as "helm", changes the ConfigMap ntctl owns.
	v2Dir := keptChart(t, "3.0.1", "debug", true)
	v2, err := chart.Load(k.Settings(), chart.Source{Path: v2Dir})
	if err != nil {
		t.Fatal(err)
	}
	hkube.ManagedFieldsManager = "helm"
	up := action.NewUpgrade(cfg)
	up.Namespace = ns
	up.ServerSideApply = "true"
	up.ResetThenReuseValues = true
	_, helmErr := up.RunWithContext(ctx, "neuraltrust-platform", v2.Chart, nil)
	hkube.ManagedFieldsManager = helm.FieldManager
	if helmErr == nil || !strings.Contains(helmErr.Error(), `conflict with "ntctl"`) {
		t.Fatalf("the helm CLI's upgrade was not refused: %v", helmErr)
	}

	out := ntctl(t, 3, "doctor", "--namespace", ns)
	if !strings.Contains(out, `the cluster refused fields "ntctl" owns`) || !strings.Contains(out, "ntctl rollback --namespace "+ns) {
		t.Fatalf("doctor:\n%s", out)
	}

	// Revision 2 never reached the cluster: the preview starts from
	// revision 1, so the ConfigMap and the rollout it causes still show.
	out = ntctl(t, 0, "upgrade", "--namespace", ns, "--chart", v2Dir, "--dry-run")
	for _, want := range []string{"from chart 3.0.0 to 3.0.1", "Revision 2 (chart 3.0.1) failed", "~ ConfigMap/kept", "~ Deployment/kept  (pods restart: checksum/config)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("dry run lacks %q:\n%s", want, out)
		}
	}
	out = ntctl(t, 0, "upgrade", "--namespace", ns, "--chart", v2Dir, "--yes", "--timeout", "2m")
	if !strings.Contains(out, "Upgraded.") {
		t.Fatalf("upgrade:\n%s", out)
	}
	if cm, _ := cs.CoreV1().ConfigMaps(ns).Get(ctx, "kept", metav1.GetOptions{}); cm.Data["level"] != "debug" {
		t.Fatalf("level = %q after the upgrade", cm.Data["level"])
	}

	// Dropping the kept claim leaves it in place, and says how to delete it.
	out = ntctl(t, 0, "upgrade", "--namespace", ns, "--chart", keptChart(t, "3.0.2", "debug", false), "--yes", "--timeout", "2m")
	if !strings.Contains(out, "PersistentVolumeClaim/data-kept  (kept in the cluster, no longer managed)") ||
		!strings.Contains(out, "kubectl delete persistentvolumeclaim data-kept --namespace "+ns) {
		t.Fatalf("upgrade dropping the claim:\n%s", out)
	}
	if _, err := cs.CoreV1().PersistentVolumeClaims(ns).Get(ctx, "data-kept", metav1.GetOptions{}); apierrors.IsNotFound(err) {
		t.Fatal("the kept claim was deleted")
	}
}
