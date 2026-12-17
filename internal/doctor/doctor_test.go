package doctor

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	rcommon "helm.sh/helm/v4/pkg/release/common"
	release "helm.sh/helm/v4/pkg/release/v1"

	"github.com/NeuralTrust/ntctl/internal/detect"
	"github.com/NeuralTrust/ntctl/internal/gatewayapi/gatewayapitest"
	"github.com/NeuralTrust/ntctl/internal/preflight"
)

const ns = "neuraltrust"

func pod(name, rs string, mutate func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: rs}}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}, ImagePullSecrets: []corev1.LocalObjectReference{{Name: "gcr-secret"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	mutate(p)
	return p
}

func waiting(reason, msg string) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", Image: "registry.example.com/app:1", RestartCount: 7,
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason, Message: msg}}}}
	}
}

func rel(status rcommon.Status, manifest string) *release.Release {
	return &release.Release{
		Name: "neuraltrust-platform", Version: 3, Namespace: ns, Manifest: manifest,
		Chart:  &chartv2.Chart{Metadata: &chartv2.Metadata{Name: "neuraltrust-platform", Version: "3.0.2"}},
		Info:   &release.Info{Status: status, Description: "Upgrade \"neuraltrust-platform\" failed: context deadline exceeded"},
		Config: map[string]any{"global": map[string]any{"platform": "kubernetes"}},
	}
}

func run(t *testing.T, r *release.Release, objs ...runtime.Object) map[string]preflight.Result {
	t.Helper()
	cs := fake.NewClientset(objs...)
	rs, err := Run(context.Background(), Input{
		Clientset: cs, Namespace: ns, Release: "neuraltrust-platform", Current: r,
		Cluster: &detect.Cluster{Version: "v1.34.0", Platform: "kubernetes", Nodes: 1, StorageClasses: []string{"standard"}, DefaultStorageClass: "standard"},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]preflight.Result{}
	for _, r := range rs {
		if _, dup := out[r.Code]; dup && strings.HasPrefix(r.Code, "NT-DR-01") {
			t.Errorf("finding %s repeated; pods of one workload should be grouped: %+v", r.Code, r)
		}
		out[r.Code] = r
	}
	return out
}

func TestRuntimeFindings(t *testing.T) {
	sc := "fast"
	oom := pod("worker-abc-1", "worker-abc", func(p *corev1.Pod) {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app",
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled"}}}}
	})
	got := run(t, rel(rcommon.StatusDeployed, ""),
		pod("proxy-7d9f-a", "proxy-7d9f", waiting("ImagePullBackOff", "Back-off pulling image: failed to authorize: 401 Unauthorized")),
		pod("proxy-7d9f-b", "proxy-7d9f", waiting("ImagePullBackOff", "Back-off pulling image: failed to authorize: 401 Unauthorized")),
		pod("mcp-9a1-a", "mcp-9a1", waiting("ErrImagePull", "failed to pull: 401 Unauthorized")),
		pod("mcp-55c-a", "mcp-55c", waiting("CreateContainerConfigError", `secret "missing-redis" not found`)),
		pod("api-6b8f-a", "api-6b8f", waiting("CrashLoopBackOff", "")),
		oom,
		pod("db-0", "db", func(p *corev1.Pod) {
			p.OwnerReferences[0].Kind = "StatefulSet"
			p.Status.Phase = corev1.PodPending
			p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse,
				Message: "0/1 nodes are available: 1 Insufficient memory. preemption: 0/1 nodes are available"}}
		}),
		&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data-db-0", Namespace: ns},
			Spec: corev1.PersistentVolumeClaimSpec{StorageClassName: &sc}, Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending}},
		&batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "db-bootstrap", Namespace: ns},
			Status: batchv1.JobStatus{Failed: 6, Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue}}}},
		&networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: ns}},
	)

	want := map[string]string{
		"NT-DR-001": "release neuraltrust-platform revision 3, chart 3.0.2, deployed",
		"NT-DR-010": "2 workloads cannot pull their images: the registry refused the credentials",
		"NT-DR-011": `mcp cannot start container app: secret "missing-redis" not found`,
		"NT-DR-012": "api container app keeps crashing",
		"NT-DR-013": "db cannot be scheduled: 1 Insufficient memory",
		"NT-DR-014": "worker container app was killed for exceeding its memory limit",
		"NT-DR-020": "volume data-db-0 is not bound (StorageClass fast)",
		"NT-DR-021": "job db-bootstrap failed (6 attempts)",
		"NT-DR-022": "1 of 1 ingresses have no address yet: gateway",
	}
	for code, msg := range want {
		r, ok := got[code]
		if !ok {
			t.Errorf("%s missing", code)
			continue
		}
		if !strings.Contains(r.Message, msg) {
			t.Errorf("%s message = %q, want it to contain %q", code, r.Message, msg)
		}
		if code != "NT-DR-001" && r.Fix == "" {
			t.Errorf("%s has no fix", code)
		}
	}
	if d := got["NT-DR-010"].Detail; len(d) != 2 || d[0] != "mcp: registry.example.com/app:1" || d[1] != "proxy: registry.example.com/app:1" {
		t.Errorf("pull detail should list each workload once with its image, got %v", d)
	}
	if !strings.Contains(got["NT-DR-010"].Fix, "gcr-secret") {
		t.Errorf("the pull finding should name the pull Secret: %q", got["NT-DR-010"].Fix)
	}
	if d := got["NT-DR-012"].Detail; len(d) == 0 || d[0] != "fake logs" {
		t.Errorf("a crash finding should carry the last log lines, got %v", d)
	}
	if !preflight.Failed(mapValues(got)) {
		t.Error("these findings should fail the run")
	}
}

func TestReleaseStates(t *testing.T) {
	if r := run(t, nil)["NT-DR-001"]; r.Severity != preflight.Warn || !strings.Contains(r.Message, "no release") {
		t.Errorf("no release: %+v", r)
	}
	r := run(t, rel(rcommon.StatusFailed, ""))["NT-DR-001"]
	if r.Severity != preflight.Fail || len(r.Detail) == 0 || !strings.Contains(r.Detail[0], "deadline") {
		t.Errorf("failed release: %+v", r)
	}
	if !strings.Contains(r.Fix, "No other finding explains it") || !strings.Contains(r.Fix, "support-bundle") {
		t.Errorf("a failed release with no other finding should point at the bundle: %q", r.Fix)
	}
	crashing := pod("api-6b8f-a", "api-6b8f", waiting("CrashLoopBackOff", ""))
	if r = run(t, rel(rcommon.StatusFailed, ""), crashing)["NT-DR-001"]; !strings.Contains(r.Fix, "findings below") {
		t.Errorf("a failed release with findings should point at them: %q", r.Fix)
	}
	r = run(t, rel(rcommon.StatusPendingUpgrade, ""))["NT-DR-001"]
	if r.Severity != preflight.Fail || !strings.Contains(r.Fix, "ntctl rollback") {
		t.Errorf("stuck upgrade: %+v", r)
	}
	r = run(t, rel(rcommon.StatusPendingInstall, ""))["NT-DR-001"]
	if r.Severity != preflight.Fail || !strings.Contains(r.Fix, "ntctl uninstall") {
		t.Errorf("stuck install: %+v", r)
	}
}

func TestReleaseShowsOperationalTelemetry(t *testing.T) {
	if r := run(t, rel(rcommon.StatusDeployed, ""))["NT-DR-001"]; !strings.HasSuffix(r.Message, "; operational telemetry off; support telemetry off") {
		t.Errorf("message = %q", r.Message)
	}
	on := rel(rcommon.StatusDeployed, "")
	on.Config = map[string]any{"global": map[string]any{"observability": map[string]any{"operationalTelemetry": true}}}
	if r := run(t, on)["NT-DR-001"]; !strings.Contains(r.Message, "; operational telemetry on, sent to NeuralTrust;") || r.Severity != preflight.OK {
		t.Errorf("message = %q (%s)", r.Message, r.Severity)
	}
}

func TestReleaseShowsTheRealTelemetryDestination(t *testing.T) {
	central := rel(rcommon.StatusDeployed, "")
	central.Config = map[string]any{"global": map[string]any{
		"controlPlane":  map[string]any{"domain": "cp.example.com"},
		"observability": map[string]any{"supportTelemetry": map[string]any{"enabled": true}},
	}}
	want := "; operational telemetry on, sent to your control plane at cp.example.com; support telemetry on, health metrics sent to your control plane at cp.example.com"
	if r := run(t, central)["NT-DR-001"]; !strings.HasSuffix(r.Message, want) {
		t.Errorf("message = %q", r.Message)
	}
	external := rel(rcommon.StatusDeployed, "")
	external.Config = map[string]any{"global": map[string]any{
		"deploymentMode": "external",
		"observability":  map[string]any{"supportTelemetry": map[string]any{"enabled": true, "region": "eu"}},
	}}
	if r := run(t, external)["NT-DR-001"]; !strings.HasSuffix(r.Message, "; support telemetry on, health metrics sent to NeuralTrust (eu, neuraltrust.ai) by the watchdog") {
		t.Errorf("message = %q", r.Message)
	}
}

func TestDeployedSecretGoneMissing(t *testing.T) {
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: proxy
spec:
  template:
    spec:
      containers:
      - name: app
        envFrom:
        - secretRef:
            name: agentgateway-config-sync
`
	got := run(t, rel(rcommon.StatusDeployed, manifest))
	r := got["NT-PF-006"]
	if r.Severity != preflight.Fail || !strings.Contains(r.Message, "agentgateway-config-sync") {
		t.Fatalf("a Secret the deployed release reads but is gone should fail: %+v", r)
	}
	if _, ok := got["NT-PF-008"]; ok {
		t.Error("the capacity check compares with free room as if nothing ran; it does not belong in doctor")
	}
}

func TestHealthyInstall(t *testing.T) {
	healthy := pod("proxy-1-a", "proxy-1", func(p *corev1.Pod) {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
	})
	got := run(t, rel(rcommon.StatusDeployed, ""), healthy)
	if preflight.Failed(mapValues(got)) {
		t.Fatalf("a healthy install should pass: %+v", got)
	}
}

func TestLogLinesAreRedacted(t *testing.T) {
	r := preflight.Result{Detail: []string{"dial postgres://nt:CANARY@db/nt failed"}}
	r.Detail[0] = clip(r.Detail[0], 300)
	if strings.Contains(r.Detail[0], "CANARY") {
		t.Fatalf("a log line kept a password: %s", r.Detail[0])
	}
}

func mapValues(m map[string]preflight.Result) []preflight.Result {
	out := make([]preflight.Result, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	return out
}

func TestPullCauses(t *testing.T) {
	p := corev1.Pod{}
	for msg, want := range map[string]string{
		`failed to resolve reference "r/x:1": r/x:1: not found`: "the image or tag is not in that registry",
		"dial tcp: lookup registry.example.com: no such host":   "the nodes cannot reach the registry",
		"pull access denied, repository does not exist":         "the registry refused the credentials",
		"something new": "the pull fails (something new)",
	} {
		if got, _ := pullCauseOf("ErrImagePull", msg, p); got != want {
			t.Errorf("pullCauseOf(%q) = %q, want %q", msg, got, want)
		}
	}
	if got, _ := pullCauseOf("InvalidImageName", "", p); got != "the image name is invalid" {
		t.Errorf("InvalidImageName = %q", got)
	}
}

func TestHTTPRouteNotAccepted(t *testing.T) {
	parent := map[string]any{"name": "shared", "namespace": "gw"}
	dyn := gatewayapitest.Client(
		gatewayapitest.Route(ns, "app", []string{"app.example.com"}, []map[string]any{parent},
			[]map[string]any{gatewayapitest.ParentStatus(parent, "Accepted", "True", "Accepted")}),
		gatewayapitest.Route(ns, "trustguard", []string{"trustguard.example.com"}, []map[string]any{parent},
			[]map[string]any{gatewayapitest.ParentStatus(parent, "ResolvedRefs", "False", "BackendNotFound")}),
	)
	rs, err := Run(context.Background(), Input{
		Clientset: fake.NewClientset(), Dynamic: dyn, Namespace: ns, Release: "neuraltrust-platform", Current: rel(rcommon.StatusDeployed, ""),
		Cluster: &detect.Cluster{Version: "v1.34.0", Platform: "kubernetes", Nodes: 1, StorageClasses: []string{"standard"}, DefaultStorageClass: "standard"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var found *preflight.Result
	for i := range rs {
		if rs[i].Code == "NT-DR-023" {
			found = &rs[i]
		}
	}
	if found == nil {
		t.Fatalf("no NT-DR-023 for a route the Gateway refused: %+v", rs)
	}
	if !strings.Contains(found.Message, "1 of 2 HTTPRoutes") || !strings.Contains(found.Message, "trustguard") ||
		len(found.Detail) != 1 || !strings.Contains(found.Detail[0], "BackendNotFound") {
		t.Errorf("finding = %+v", found)
	}
}

func TestOnlyTheCurrentRevisionIsDiagnosed(t *testing.T) {
	rs := func(name string, rev string) *appsv1.ReplicaSet {
		return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns,
			Annotations:     map[string]string{"deployment.kubernetes.io/revision": rev},
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "proxy"}}}}
	}
	unready := func(p *corev1.Pod) {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(time.Now().Add(-time.Hour))}}}}
	}
	crashing := pod("db-0", "db", func(p *corev1.Pod) {
		p.OwnerReferences[0].Kind = "StatefulSet"
		p.Labels = map[string]string{"controller-revision-hash": "db-1"}
		waiting("CrashLoopBackOff", "")(p)
	})
	got := run(t, rel(rcommon.StatusFailed, ""),
		rs("proxy-1a", "1"), rs("proxy-2b", "2"), rs("proxy-3c", "3"),
		pod("proxy-1a-x", "proxy-1a", unready),
		pod("proxy-2b-x", "proxy-2b", unready),
		pod("proxy-3c-x", "proxy-3c", unready),
		&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: ns}, Status: appsv1.StatefulSetStatus{UpdateRevision: "db-2"}},
		crashing,
	)
	r, ok := got["NT-DR-015"]
	if !ok {
		t.Fatalf("readiness finding missing: %v", got)
	}
	if strings.Contains(r.Message, "pods]") {
		t.Errorf("only the current rollout's pod is diagnosed: %q", r.Message)
	}
	if len(r.Detail) == 0 || r.Detail[0] != "from the current rollout; 2 pods of earlier revisions still running, not diagnosed" {
		t.Errorf("detail = %q", r.Detail)
	}
	if _, ok := got["NT-DR-012"]; ok {
		t.Error("a StatefulSet pod of an earlier revision is not diagnosed")
	}
}

// generatorHook is a release hook of a chart whose generator writes
// platform-secrets and a config-sync certificate.
var generatorHook = []*release.Hook{{Manifest: `apiVersion: v1
kind: ConfigMap
metadata: {name: neuraltrust-generator-spec-trustguard}
data:
  spec.json: '[{"key":"AUTH_SECRET","type":"alnum"},{"key":"tls","type":"tls","secret":"trustguard-configsync-tls","cn":"x","sans":["x"]}]'
---
apiVersion: batch/v1
kind: Job
metadata: {name: neuraltrust-platform-secrets-generator}
spec:
  template:
    spec:
      containers:
      - name: generate
        env:
        - {name: GENERATED_SECRET, value: platform-secrets}
`}}

func TestMissingGeneratorSecretNamesTheGenerator(t *testing.T) {
	r := rel(rcommon.StatusDeployed, "")
	r.Hooks = generatorHook
	for _, msg := range []string{`secret "platform-secrets" not found`, `couldn't find key AUTH_SECRET in Secret neuraltrust/platform-secrets`} {
		got := run(t, r, pod("app-abc-1", "app-abc", waiting("CreateContainerConfigError", msg)))
		if fix := got["NT-DR-011"].Fix; !strings.Contains(fix, "secrets generator") || !strings.Contains(fix, "--no-hooks") {
			t.Errorf("%s: fix = %q, want the generator named", msg, fix)
		}
	}
	got := run(t, r, pod("app-abc-1", "app-abc", waiting("CreateContainerConfigError", `secret "operator-owned" not found`)))
	if fix := got["NT-DR-011"].Fix; strings.Contains(fix, "secrets generator") {
		t.Errorf("an operator's Secret is not the generator's: %q", fix)
	}
}

func TestLeftoverSecrets(t *testing.T) {
	r := rel(rcommon.StatusDeployed, `apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
spec:
  template:
    spec:
      imagePullSecrets: [{name: gcr-secret}]
      containers:
      - name: app
        envFrom: [{secretRef: {name: platform-secrets}}]
      volumes:
      - name: tls
        secret: {secretName: trustguard-configsync-tls}
---
apiVersion: v1
kind: Secret
metadata: {name: postgresql-secrets}
`)
	r.Hooks = generatorHook
	secret := func(name string, labels, ann map[string]string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: labels, Annotations: ann}}
	}
	helm := map[string]string{"meta.helm.sh/release-name": "neuraltrust-platform"}
	gen := map[string]string{"app.kubernetes.io/managed-by": "neuraltrust-secrets-generator"}
	objs := []runtime.Object{
		secret("platform-secrets", gen, nil),
		secret("trustguard-configsync-tls", nil, map[string]string{"neuraltrust.ai/secrets-generator": "managed"}),
		secret("postgresql-secrets", nil, helm),
		secret("gcr-secret", nil, nil),
		secret("neuraltrust-generated", gen, nil),
		secret("neuraltrust-generated-trustguard-configsync-tls", gen, nil),
		secret("control-plane-secrets", nil, helm),
		secret("clickhouse-secrets", map[string]string{"app.kubernetes.io/instance": "neuraltrust-platform"}, nil),
		secret("someone-elses", nil, nil),
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "sh.helm.release.v1.neuraltrust-platform.v3", Namespace: ns,
			Labels: map[string]string{"app.kubernetes.io/instance": "neuraltrust-platform"}}, Type: "helm.sh/release.v1"},
	}
	got := run(t, r, objs...)["NT-DR-024"]
	want := "4 Secrets from earlier chart versions are no longer read: clickhouse-secrets, control-plane-secrets, neuraltrust-generated, neuraltrust-generated-trustguard-configsync-tls"
	if got.Message != want || got.Severity != preflight.OK {
		t.Fatalf("NT-DR-024 = %+v\nwant %q, severity OK", got, want)
	}
	if !strings.Contains(got.Fix, "delete secret clickhouse-secrets control-plane-secrets") || !strings.Contains(got.Fix, "into platform-secrets") {
		t.Errorf("fix = %q", got.Fix)
	}
	// Until the generator has written its Secret, the old ones may be where it
	// copies credentials from.
	if _, ok := run(t, r, objs[1:]...)["NT-DR-024"]; ok {
		t.Error("leftovers reported while platform-secrets is missing")
	}
}

func TestRerenderedCredentials(t *testing.T) {
	helmLabels := map[string]string{"app.kubernetes.io/managed-by": "Helm"}
	argo := map[string]string{"argocd.argoproj.io/tracking-id": "nt:/Secret:neuraltrust/platform-secrets"}
	shared := func(labels, ann map[string]string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "platform-secrets", Namespace: ns, Labels: labels, Annotations: ann}}
	}
	app := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "control-plane-app", Namespace: ns}}
	dedicated := rel(rcommon.StatusDeployed, "")
	dedicated.Config = map[string]any{"global": map[string]any{"deploymentMode": "dedicated"}}
	cases := map[string]struct {
		rel     *release.Release
		objs    []runtime.Object
		want    bool
		fixHint string
	}{
		"hybrid under Argo":           {nil, []runtime.Object{shared(helmLabels, argo)}, true, "generator.enabled: true"},
		"dedicated under Argo":        {dedicated, []runtime.Object{shared(helmLabels, argo)}, true, "hybrid or dedicated"},
		"external under Argo":         {nil, []runtime.Object{shared(helmLabels, argo), app}, true, "3.10 or later"},
		"applied without a release":   {nil, []runtime.Object{shared(helmLabels, nil)}, true, ""},
		"a Helm release, no Argo":     {rel(rcommon.StatusDeployed, ""), []runtime.Object{shared(helmLabels, nil)}, false, ""},
		"the generator's own":         {nil, []runtime.Object{shared(map[string]string{"app.kubernetes.io/managed-by": "neuraltrust-secrets-generator"}, argo)}, false, ""},
		"taken over by the generator": {nil, []runtime.Object{shared(helmLabels, map[string]string{"neuraltrust.ai/secrets-generator": "managed"})}, false, ""},
		"no platform-secrets":         {nil, nil, false, ""},
		// 3.7 to 3.9: the generator wrote neuraltrust-generated after the
		// rendered platform-secrets was last written, so nothing renders it.
		"a leftover beside the earlier generator": {nil, []runtime.Object{aged(shared(helmLabels, argo), -48*time.Hour),
			aged(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "neuraltrust-generated", Namespace: ns,
				Labels: map[string]string{"app.kubernetes.io/managed-by": "neuraltrust-secrets-generator"}}}, -24*time.Hour)}, false, ""},
		// Rendered again after the generator Secret appeared (turned off again).
		"rendered after the generator Secret": {nil, []runtime.Object{aged(shared(helmLabels, argo), -1*time.Hour),
			aged(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "neuraltrust-generated", Namespace: ns,
				Labels: map[string]string{"app.kubernetes.io/managed-by": "neuraltrust-secrets-generator"}}}, -24*time.Hour)}, true, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r, ok := run(t, c.rel, c.objs...)["NT-DR-025"]
			if ok != c.want {
				t.Fatalf("NT-DR-025 reported = %v, want %v: %+v", ok, c.want, r)
			}
			if ok && (r.Severity != preflight.Fail || !strings.Contains(r.Fix, c.fixHint)) {
				t.Errorf("finding = %+v", r)
			}
		})
	}
}

// aged sets a Secret's creation time relative to now.
func aged(s *corev1.Secret, d time.Duration) *corev1.Secret {
	s.CreationTimestamp = metav1.NewTime(time.Now().Add(d))
	return s
}

// TestClipKeepsTheCause: wrapped Go errors put the cause last, so a long line
// keeps its start and its end and loses its middle.
func TestClipKeepsTheCause(t *testing.T) {
	line := `failed to start application: could not build arguments for function "main".run (github.com/NeuralTrust/DataAgent/cmd/dataagent/main.go:57): ` +
		strings.Repeat(`failed to build *x.Y: could not build arguments for function "z".New (z.go:49): `, 6) +
		`config: reading tenant from ENROLMENT_TOKEN: malformed jwt: want 3 segments`
	got := clip(line, 300)
	if !strings.HasPrefix(got, "failed to start application") ||
		!strings.HasSuffix(got, "reading tenant from ENROLMENT_TOKEN: malformed jwt: want 3 segments") || !strings.Contains(got, " … ") {
		t.Errorf("clip = %q", got)
	}
	if len(got) > 300+len(" … ") {
		t.Errorf("clip is %d bytes long", len(got))
	}
	if short := "no need to cut"; clip(short, 300) != short {
		t.Errorf("a short line changed: %q", clip(short, 300))
	}
	// Cuts land on rune boundaries.
	if got := clip(strings.Repeat("é", 400), 300); !utf8.ValidString(got) {
		t.Errorf("clip split a rune: %q", got)
	}
}

// TestOOMKilledCrashIsOneFinding: a container the kernel keeps killing for
// its memory limit is in CrashLoopBackOff too; it is reported once, as NT-DR-014.
func TestOOMKilledCrashIsOneFinding(t *testing.T) {
	got := run(t, rel(rcommon.StatusDeployed, ""), pod("mcp-1-a", "mcp-1", func(p *corev1.Pod) {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", RestartCount: 3,
			State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137}}}}
	}))
	if _, ok := got["NT-DR-012"]; ok {
		t.Errorf("an OOM-killed container was also reported as crashing: %+v", got["NT-DR-012"])
	}
	if _, ok := got["NT-DR-014"]; !ok {
		t.Errorf("NT-DR-014 missing: %v", got)
	}
}

func TestCrashWithNoLogs(t *testing.T) {
	for _, logs := range [][]string{nil, {""}, {"(no logs: previous terminated container not found)"}} {
		if !wroteNothing(logs) {
			t.Errorf("wroteNothing(%q) = false", logs)
		}
	}
	if wroteNothing([]string{"", "panic: boom"}) {
		t.Error("a log with a line is not empty")
	}
	c := corev1.ContainerStatus{LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1, Reason: "Error"}}}
	if got := exitOf(c); got != "last exit: code 1 (Error)" {
		t.Errorf("exitOf = %q", got)
	}
}

// TestInterruptedRelease: a revision Helm marked failed because the client
// stopped says so, and does not send the operator to unrelated findings.
func TestInterruptedRelease(t *testing.T) {
	r := rel(rcommon.StatusFailed, "")
	r.Info.Description = `Upgrade "neuraltrust-platform" failed: context canceled`
	got := run(t, r)["NT-DR-001"]
	if !strings.Contains(got.Message, "stopped before it finished") || !strings.Contains(got.Fix, "Run `ntctl upgrade` again") || !strings.Contains(got.Fix, "ntctl rollback") {
		t.Errorf("interrupted release: %+v", got)
	}
	// A wait that timed out is not an interruption: the findings explain it.
	timedOut := run(t, rel(rcommon.StatusFailed, ""))["NT-DR-001"]
	if strings.Contains(timedOut.Message, "stopped before it finished") {
		t.Errorf("a timed-out wait was taken for an interruption: %+v", timedOut)
	}
}

// TestConflictedRelease: a revision the API server refused because another
// field manager owns the fields says who, and how to get out of it, instead
// of pointing at findings that do not explain it (AUT-1177).
func TestConflictedRelease(t *testing.T) {
	r := rel(rcommon.StatusFailed, "")
	r.Info.Description = `Upgrade "neuraltrust-platform" failed: failed to update Secret "redis-secrets": Apply failed with 1 conflict: conflict with "ntctl": .stringData.APP_ENCRYPTION_KEY`
	got := run(t, r)["NT-DR-001"]
	if !strings.Contains(got.Message, `the cluster refused fields "ntctl" owns`) || !strings.Contains(got.Fix, "ntctl rollback --namespace "+ns) || !strings.Contains(got.Fix, "--force-conflicts") {
		t.Errorf("helm over ntctl: %+v", got)
	}
	r.Info.Description = `Upgrade "neuraltrust-platform" failed: Apply failed with 2 conflicts: conflicts with "helm": .data.REDIS_URL`
	got = run(t, r)["NT-DR-001"]
	if !strings.Contains(got.Message, `fields "helm" owns`) || !strings.Contains(got.Fix, "resource-policy: keep") || strings.Contains(got.Fix, "No other finding") {
		t.Errorf("ntctl over helm: %+v", got)
	}
}

// The PostgreSQL server logs the logins it refuses; that is its clients'
// failure, not its own, so NT-DR-027 skips the datastore's own container.
func TestServesSkipsTheDatastoreItself(t *testing.T) {
	p := corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{
		{Name: "postgresql", Ports: []corev1.ContainerPort{{ContainerPort: 5432}}},
		{Name: "data-plane", Ports: []corev1.ContainerPort{{ContainerPort: 8081}}},
	}}}
	if !serves(p, "postgresql", "PostgreSQL") {
		t.Error("the PostgreSQL server container is not recognised")
	}
	if serves(p, "data-plane", "PostgreSQL") || serves(p, "postgresql", "Redis") {
		t.Error("a client container is taken for the datastore")
	}
}
