package diff

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

const base = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: proxy
  labels:
    helm.sh/chart: neuraltrust-platform-3.0.2
    app.kubernetes.io/version: "3.0.2"
spec:
  replicas: 2
  selector:
    matchLabels: {app: proxy}
  template:
    metadata:
      annotations:
        checksum/config: aaa
    spec:
      containers:
      - name: proxy
        image: registry.example.com/proxy:1.0.0
        envFrom:
        - secretRef:
            name: tokens
---
apiVersion: v1
kind: Secret
metadata:
  name: tokens
stringData:
  TOKEN: CANARY-old
  OTHER: same
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: db
spec:
  serviceName: db
  selector:
    matchLabels: {app: db}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data
spec:
  storageClassName: standard
  accessModes: [ReadWriteOnce]
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
data:
  level: info
`

func parse(t *testing.T, s string) []manifest.Object {
	t.Helper()
	objs, err := manifest.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return objs
}

func compare(t *testing.T, to string) Result {
	t.Helper()
	return Compare(parse(t, base), parse(t, to))
}

func TestNothingMeaningfulChanged(t *testing.T) {
	// A new chart version on the objects' own labels is not a change.
	to := strings.NewReplacer("neuraltrust-platform-3.0.2", "neuraltrust-platform-3.0.3", `"3.0.2"`, `"3.0.3"`).Replace(base)
	if r := compare(t, to); !r.Empty() {
		t.Fatalf("volatile labels should not count: %+v", r.Changes)
	}
}

// A new checksum in the pod template rolls the pods, so it is listed even
// when nothing else in the workload changes (AUT-1177).
func TestPodTemplateOnlyChangesRestartPods(t *testing.T) {
	to := strings.NewReplacer("checksum/config: aaa", "checksum/config: bbb").Replace(base)
	r := compare(t, to)
	if len(r.Changes) != 1 || r.Changes[0].Name != "proxy" || r.Changes[0].Op != Changed || strings.Join(r.Changes[0].Restarts, ",") != "checksum/config" {
		t.Fatalf("changes = %+v", r.Changes)
	}
	if len(r.Blocking()) != 0 {
		t.Fatalf("a restart is safe: %+v", r.Blocking())
	}
	var out bytes.Buffer
	r.Print(&out, false)
	if !strings.Contains(out.String(), "~ Deployment/proxy  (pods restart: checksum/config)") || !strings.Contains(out.String(), "0 added, 1 changed, 0 removed") {
		t.Fatalf("print:\n%s", out.String())
	}
	// So does a new chart label in the pod template, and a real change
	// elsewhere in the workload is shown as its diff instead.
	labelled := func(v string) string {
		return strings.Replace(base, "        checksum/config: aaa", "        checksum/config: aaa\n      labels:\n        helm.sh/chart: neuraltrust-platform-"+v, 1)
	}
	if r := Compare(parse(t, labelled("3.0.2")), parse(t, labelled("3.0.3"))); len(r.Changes) != 1 || strings.Join(r.Changes[0].Restarts, ",") != "helm.sh/chart" {
		t.Fatalf("label: %+v", r.Changes)
	}
	to = strings.NewReplacer("checksum/config: aaa", "checksum/config: bbb", "replicas: 2", "replicas: 3").Replace(base)
	if r := compare(t, to); len(r.Changes) != 1 || r.Changes[0].Restarts != nil || r.Changes[0].Unified == "" {
		t.Fatalf("with another change: %+v", r.Changes)
	}
}

func TestSafeChanges(t *testing.T) {
	to := strings.NewReplacer("replicas: 2", "replicas: 3", "proxy:1.0.0", "proxy:1.1.0", "level: info", "level: debug").Replace(base) +
		"---\napiVersion: v1\nkind: Service\nmetadata:\n  name: new\n"
	r := compare(t, to)
	if len(r.Blocking()) != 0 {
		t.Fatalf("replicas, image and ConfigMap changes are safe: %+v", r.Blocking())
	}
	ops := map[string]Op{}
	for _, c := range r.Changes {
		ops[c.Kind+"/"+c.Name] = c.Op
	}
	if ops["Deployment/proxy"] != Changed || ops["ConfigMap/settings"] != Changed || ops["Service/new"] != Added {
		t.Fatalf("ops = %v", ops)
	}
}

func TestBlockingChanges(t *testing.T) {
	cases := map[string]struct{ from, to, want string }{
		"deployment selector": {"matchLabels: {app: proxy}", "matchLabels: {app: gateway}", "spec.selector is immutable"},
		"statefulset service": {"serviceName: db", "serviceName: db-headless", "spec.serviceName is immutable"},
		"pvc class":           {"storageClassName: standard", "storageClassName: fast", "spec.storageClassName is immutable"},
		"pvc access":          {"accessModes: [ReadWriteOnce]", "accessModes: [ReadWriteMany]", "spec.accessModes is immutable"},
		"secret key removed":  {"  OTHER: same\n", "", "removes Secret key OTHER"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := compare(t, strings.Replace(base, c.from, c.to, 1))
			b := r.Blocking()
			if len(b) != 1 || !strings.Contains(strings.Join(b[0].Blocking, ";"), c.want) {
				t.Fatalf("blocking = %+v, want %q", b, c.want)
			}
		})
	}
}

func TestRemovingDataKindsBlocks(t *testing.T) {
	without := func(kind string) string {
		var keep []string
		for _, doc := range strings.Split(base, "---\n") {
			if !strings.Contains(doc, "kind: "+kind+"\n") {
				keep = append(keep, doc)
			}
		}
		return strings.Join(keep, "---\n")
	}
	for _, kind := range []string{"Secret", "StatefulSet", "PersistentVolumeClaim"} {
		if b := compare(t, without(kind)).Blocking(); len(b) != 1 || b[0].Op != Removed {
			t.Errorf("removing a %s should block: %+v", kind, b)
		}
	}
	if b := compare(t, without("ConfigMap")).Blocking(); len(b) != 0 {
		t.Errorf("removing a ConfigMap is safe: %+v", b)
	}
}

func TestRemovingKeptResourcesDoesNotBlock(t *testing.T) {
	keep := "\n  annotations:\n    helm.sh/resource-policy: keep"
	cases := map[string]string{
		"Secret":                "  name: tokens",
		"StatefulSet":           "  name: db",
		"PersistentVolumeClaim": "  name: data",
	}
	for kind, name := range cases {
		t.Run(kind, func(t *testing.T) {
			from := strings.Replace(base, "kind: "+kind+"\nmetadata:\n"+name, "kind: "+kind+"\nmetadata:\n"+name+keep, 1)
			var to []string
			for _, doc := range strings.Split(from, "---\n") {
				if !strings.Contains(doc, "kind: "+kind+"\n") {
					to = append(to, doc)
				}
			}
			r := Compare(parse(t, from), parse(t, strings.Join(to, "---\n")))
			if b := r.Blocking(); len(b) != 0 {
				t.Fatalf("a kept %s should not block: %+v", kind, b)
			}
			if len(r.Changes) != 1 || r.Changes[0].Op != Removed || !r.Changes[0].Kept {
				t.Fatalf("want one removed, kept %s: %+v", kind, r.Changes)
			}
			var out bytes.Buffer
			r.Print(&out, false)
			if !strings.Contains(out.String(), "kept in the cluster") {
				t.Fatalf("output should say it is kept:\n%s", out.String())
			}
		})
	}
}

func TestRemovingAnUnreadSecretKeyDoesNotBlock(t *testing.T) {
	// The key leaves the Secret and nothing in the target reads it: the
	// chart moved it to a ConfigMap, or stopped needing it.
	reader := "        envFrom:\n        - secretRef:\n            name: tokens\n"
	cases := map[string]string{
		"no reader left":       "",
		"explicit env wins":    "        env:\n        - name: OTHER\n          value: from-config\n" + reader,
		"volume of other keys": "        volumeMounts: []\n      volumes:\n      - name: t\n        secret:\n          secretName: tokens\n          items:\n          - key: TOKEN\n            path: token\n",
	}
	for name, with := range cases {
		t.Run(name, func(t *testing.T) {
			to := strings.Replace(strings.Replace(base, reader, with, 1), "  OTHER: same\n", "", 1)
			r := compare(t, to)
			if b := r.Blocking(); len(b) != 0 {
				t.Fatalf("an unread key should not block: %+v", b)
			}
			var out bytes.Buffer
			r.Print(&out, false)
			if !strings.Contains(out.String(), "keys removed: OTHER, read by nothing") {
				t.Fatalf("output should say nothing reads it:\n%s", out.String())
			}
		})
	}
}

func TestRemovingAnEmptySecretKeyDoesNotBlock(t *testing.T) {
	// The workload still reads OTHER through an optional reference; it was
	// empty, so it becomes unset instead.
	from := strings.Replace(base, "OTHER: same", `OTHER: ""`, 1)
	to := strings.Replace(from, "  OTHER: \"\"\n", "", 1)
	r := Compare(parse(t, from), parse(t, to))
	if b := r.Blocking(); len(b) != 0 {
		t.Fatalf("an empty key should not block: %+v", b)
	}
	var out bytes.Buffer
	r.Print(&out, false)
	if !strings.Contains(out.String(), "keys removed: OTHER, all empty") {
		t.Fatalf("output should say it was empty:\n%s", out.String())
	}
}

func TestRemovingASecretKeyStillReadBlocks(t *testing.T) {
	reader := "        envFrom:\n        - secretRef:\n            name: tokens\n"
	cases := map[string]string{
		"envFrom":      reader,
		"secretKeyRef": "        env:\n        - name: X\n          valueFrom:\n            secretKeyRef:\n              name: tokens\n              key: OTHER\n",
		"whole volume": "      volumes:\n      - name: t\n        secret:\n          secretName: tokens\n",
	}
	for name, with := range cases {
		t.Run(name, func(t *testing.T) {
			to := strings.Replace(strings.Replace(base, reader, with, 1), "  OTHER: same\n", "", 1)
			b := compare(t, to).Blocking()
			if len(b) != 1 || !strings.Contains(strings.Join(b[0].Blocking, ";"), "removes Secret key OTHER, which Deployment/proxy still reads") {
				t.Fatalf("blocking = %+v", b)
			}
		})
	}
}

func TestRemovingKeysFromAKeptSecretStillBlocks(t *testing.T) {
	// keep only stops Helm deleting the object; a key that leaves a Secret
	// still rendered is removed by the upgrade's patch.
	from := strings.Replace(base, "metadata:\n  name: tokens", "metadata:\n  name: tokens\n  annotations:\n    helm.sh/resource-policy: keep", 1)
	to := strings.Replace(from, "  OTHER: same\n", "", 1)
	if b := Compare(parse(t, from), parse(t, to)).Blocking(); len(b) != 1 {
		t.Fatalf("removing a key from a kept Secret should block: %+v", b)
	}
}

func TestSecretValuesNeverShown(t *testing.T) {
	r := compare(t, strings.Replace(base, "TOKEN: CANARY-old", "TOKEN: CANARY-new", 1))
	if len(r.Changes) != 1 || r.Changes[0].SecretKeys == nil || r.Changes[0].SecretKeys.Changed[0] != "TOKEN" {
		t.Fatalf("a new Secret value should be reported by key: %+v", r.Changes)
	}
	var out bytes.Buffer
	r.Print(&out, true)
	if strings.Contains(out.String(), "CANARY") {
		t.Fatalf("a Secret value was printed:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "new values: TOKEN") {
		t.Fatalf("output should name the key:\n%s", out.String())
	}
}

func TestSecretDataAndStringDataAgree(t *testing.T) {
	// The same value as base64 data and as stringData is not a change.
	// The base64 is computed so secret scanners do not mistake it for a key.
	enc := base64.StdEncoding.EncodeToString
	to := strings.Replace(base, "stringData:\n  TOKEN: CANARY-old\n  OTHER: same",
		"data:\n  TOKEN: "+enc([]byte("CANARY-old"))+"\n  OTHER: "+enc([]byte("same")), 1)
	r := compare(t, to)
	for _, c := range r.Changes {
		if c.SecretKeys != nil {
			t.Fatalf("equal values in data and stringData reported as changed: %+v", c.SecretKeys)
		}
	}
}

func TestPrintShowsDiff(t *testing.T) {
	var out bytes.Buffer
	compare(t, strings.Replace(base, "replicas: 2", "replicas: 3", 1)).Print(&out, true)
	for _, want := range []string{"0 added, 1 changed, 0 removed", "~ Deployment/proxy", "-  replicas: 2", "+  replicas: 3"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestImageChanges(t *testing.T) {
	to := strings.Replace(base, "registry.example.com/proxy:1.0.0", "registry.example.com/proxy:1.1.0", 1) + `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
spec:
  template:
    spec:
      containers:
      - name: worker
        image: registry.example.com/worker:2.0.0
`
	from := base + `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
spec:
  template:
    spec:
      initContainers:
      - name: migrate
        image: registry.example.com/proxy:1.0.0
      containers:
      - name: worker
        image: other.example.com/worker:2.0.0
`
	res := Compare(parse(t, from), parse(t, to))
	var proxy, worker Change
	for _, c := range res.Changes {
		switch c.Name {
		case "proxy":
			proxy = c
		case "worker":
			worker = c
		}
	}
	if len(proxy.Images) != 1 || proxy.Images[0].String() != "proxy 1.0.0 → 1.1.0" {
		t.Fatalf("proxy images = %+v", proxy.Images)
	}
	// A new registry shows both references; the removed init container is
	// not an image change.
	if len(worker.Images) != 1 || worker.Images[0].String() != "other.example.com/worker:2.0.0 → registry.example.com/worker:2.0.0" {
		t.Fatalf("worker images = %+v", worker.Images)
	}
	if got := len(res.Components()); got != 2 {
		t.Fatalf("components = %+v, want 2", res.Components())
	}
	var out bytes.Buffer
	res.Print(&out, false)
	for _, want := range []string{"Image versions:\n  other.example.com", "  proxy 1.0.0 → 1.1.0\n", "~ Deployment/proxy  proxy 1.0.0 → 1.1.0"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestComponentsCountsAnImageOnce(t *testing.T) {
	two := func(tag string) string {
		var b strings.Builder
		for _, n := range []string{"a", "b"} {
			b.WriteString("---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + n +
				"\nspec:\n  template:\n    spec:\n      containers:\n      - name: w\n        image: example.com/fw@" + tag + "\n")
		}
		return b.String()
	}
	res := Compare(parse(t, two("sha256:aa")), parse(t, two("sha256:bb")))
	if c := res.Components(); len(c) != 1 || c[0].String() != "fw sha256:aa → sha256:bb" {
		t.Fatalf("components = %+v", c)
	}
}

// AUT-1196: a Secret the old release rendered, that nothing reads or names,
// such as a self-signed TLS Secret left by an older chart's Ingress path.
const orphan = `---
apiVersion: v1
kind: Secret
metadata:
  name: neuraltrust-ingress-tls
type: kubernetes.io/tls
data:
  tls.crt: Y2VydA==
  tls.key: a2V5
`

func TestRemovingASecretNamedByNothing(t *testing.T) {
	from, to := parse(t, base+orphan), parse(t, base)
	outsideNone := func(string) string { return "" }

	r := CompareUsing(from, to, outsideNone)
	if b := r.Blocking(); len(b) != 0 {
		t.Fatalf("a Secret named by nothing, inside or outside the release, should not block: %+v", b)
	}
	if len(r.Changes) != 1 || !r.Changes[0].Unread || r.Changes[0].Op != Removed {
		t.Fatalf("want one removed, unread Secret: %+v", r.Changes)
	}
	var out bytes.Buffer
	r.Print(&out, false)
	if !strings.Contains(out.String(), "- Secret/neuraltrust-ingress-tls  (read by nothing)") {
		t.Fatalf("output should say it is read by nothing:\n%s", out.String())
	}

	// Without a look outside the manifests, nothing is assumed.
	if b := Compare(from, to).Blocking(); len(b) != 1 {
		t.Fatalf("with nothing checked outside the release it should still block: %+v", b)
	}

	// Something outside the release still serves it.
	r = CompareUsing(from, to, func(name string) string {
		if name == "neuraltrust-ingress-tls" {
			return "Gateway kgateway-system/internal listener https"
		}
		return ""
	})
	b := r.Blocking()
	if len(b) != 1 || !strings.Contains(b[0].Blocking[0], "Gateway kgateway-system/internal listener https still references it") {
		t.Fatalf("a Secret a Gateway serves should block, naming the Gateway: %+v", b)
	}
}

func TestRemovingASecretSomethingNamesBlocks(t *testing.T) {
	outsideNone := func(string) string { return "" }
	for name, user := range map[string]string{
		"Ingress tls": `---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
spec:
  tls:
  - secretName: neuraltrust-ingress-tls
`,
		"imagePullSecrets": `---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: puller
imagePullSecrets:
- name: neuraltrust-ingress-tls
`,
		"an annotation": `---
apiVersion: v1
kind: ConfigMap
metadata:
  name: note
  annotations:
    example.com/cert: neuraltrust-ingress-tls
`,
	} {
		t.Run(name, func(t *testing.T) {
			// The user is in the old release only; it still blocks, since
			// the old release reads the Secret until the upgrade ends.
			r := CompareUsing(parse(t, base+orphan+user), parse(t, base), outsideNone)
			var blocked bool
			for _, c := range r.Blocking() {
				if c.Name == "neuraltrust-ingress-tls" && strings.Contains(strings.Join(c.Blocking, ";"), "names it") {
					blocked = true
				}
			}
			if !blocked {
				t.Fatalf("a Secret named by %s should block: %+v", name, r.Changes)
			}
		})
	}
}

func TestAnObjectSharingTheSecretsNameInItsMetadataIsNotAUse(t *testing.T) {
	// A ConfigMap that happens to be called the same, or carries it as a
	// label, does not read the Secret.
	same := `---
apiVersion: v1
kind: ConfigMap
metadata:
  name: neuraltrust-ingress-tls
  labels:
    app: neuraltrust-ingress-tls
`
	r := CompareUsing(parse(t, base+orphan+same), parse(t, base+same), func(string) string { return "" })
	if b := r.Blocking(); len(b) != 0 {
		t.Fatalf("a name in another object's metadata is not a use: %+v", b)
	}
}
