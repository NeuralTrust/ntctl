package diff

import (
	"strings"
	"testing"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

const working = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: proxy
spec:
  template:
    metadata:
      annotations:
        checksum/secrets: aaa
    spec:
      containers:
      - name: proxy
        image: registry.example.com/proxy:1.0.0
        resources:
          limits: {cpu: "1", memory: 512Mi}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
spec:
  template:
    spec:
      containers:
      - name: worker
        image: registry.example.com/worker:1.0.0
---
apiVersion: v1
kind: Secret
metadata:
  name: tokens
stringData:
  TOKEN: one
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: dropped
data:
  a: b
`

// The failed revision moves both images and the Secret, adds a ConfigMap
// and drops one.
var failedRev = strings.NewReplacer(
	"proxy:1.0.0", "proxy:2.0.0", "worker:1.0.0", "worker:2.0.0", "checksum/secrets: aaa", "checksum/secrets: bbb",
	"TOKEN: one", "TOKEN: two", "name: dropped", "name: added",
).Replace(working)

// cluster serves live objects by kind/name; a nil entry is a 404, and a
// missing one could not be read.
type cluster map[string]manifest.Object

func (c cluster) lookup(o manifest.Object) (manifest.Object, bool) {
	l, ok := c[o.Kind()+"/"+o.Name()]
	return l, ok
}

// live is how the API server returns a rendered object: defaults added,
// quantities normalised, stringData folded into data, status set.
func live(t *testing.T, doc string, kind, name string) manifest.Object {
	t.Helper()
	for _, o := range parse(t, doc) {
		if o.Kind() != kind || o.Name() != name {
			continue
		}
		o = manifest.Object(deepCopy(map[string]any(o)).(map[string]any))
		o["status"] = map[string]any{"replicas": int64(1)}
		md := o["metadata"].(map[string]any)
		md["uid"] = "1234"
		md["annotations"] = map[string]any{"deployment.kubernetes.io/revision": "3"}
		if c, ok := dig(map[string]any(o), []string{"spec", "template", "spec", "containers"}).([]any); ok {
			ct := c[0].(map[string]any)
			ct["terminationMessagePath"] = "/dev/termination-log"
			if lim, ok := dig(ct, []string{"resources", "limits"}).(map[string]any); ok {
				lim["cpu"] = "1000m"
			}
		}
		if kind == "Secret" {
			o = manifest.Object(secretData(o))
		}
		return o
	}
	t.Fatalf("no %s/%s", kind, name)
	return nil
}

func names(objs []manifest.Object) map[string]manifest.Object {
	out := map[string]manifest.Object{}
	for _, o := range objs {
		out[o.Kind()+"/"+o.Name()] = o
	}
	return out
}

func image(o manifest.Object) string {
	return containerImages(o)[0].To
}

// A revision the API server refused entirely: the cluster still runs the
// working revision, so that is what the preview starts from.
func TestRunningAfterARefusedRevision(t *testing.T) {
	c := cluster{
		"Deployment/proxy":  live(t, working, "Deployment", "proxy"),
		"Deployment/worker": live(t, working, "Deployment", "worker"),
		"Secret/tokens":     live(t, working, "Secret", "tokens"),
		"ConfigMap/dropped": live(t, working, "ConfigMap", "dropped"),
		"ConfigMap/added":   nil,
	}
	got := names(Running(parse(t, failedRev), parse(t, working), c.lookup))
	if image(got["Deployment/proxy"]) != "registry.example.com/proxy:1.0.0" || image(got["Deployment/worker"]) != "registry.example.com/worker:1.0.0" {
		t.Fatalf("workloads: %v", got)
	}
	if secretValues(got["Secret/tokens"])["TOKEN"] != hash([]byte("one")) {
		t.Fatalf("Secret: %v", got["Secret/tokens"])
	}
	if got["ConfigMap/dropped"] == nil || got["ConfigMap/added"] != nil {
		t.Fatalf("added and removed objects: %v", got)
	}
	// So upgrading to the failed revision's render shows every change.
	r := Compare(Running(parse(t, failedRev), parse(t, working), c.lookup), parse(t, failedRev))
	if len(r.Changes) != 5 {
		t.Fatalf("changes = %+v", r.Changes)
	}
}

// A revision applied in part: each object is taken as the cluster holds it.
func TestRunningAfterAPartlyAppliedRevision(t *testing.T) {
	c := cluster{
		"Deployment/proxy":  live(t, failedRev, "Deployment", "proxy"),
		"Deployment/worker": live(t, working, "Deployment", "worker"),
		"Secret/tokens":     live(t, failedRev, "Secret", "tokens"),
		"ConfigMap/added":   live(t, failedRev, "ConfigMap", "added"),
		"ConfigMap/dropped": nil,
	}
	got := names(Running(parse(t, failedRev), parse(t, working), c.lookup))
	if image(got["Deployment/proxy"]) != "registry.example.com/proxy:2.0.0" || image(got["Deployment/worker"]) != "registry.example.com/worker:1.0.0" {
		t.Fatalf("workloads: %v", got)
	}
	if secretValues(got["Secret/tokens"])["TOKEN"] != hash([]byte("two")) || got["ConfigMap/added"] == nil || got["ConfigMap/dropped"] != nil {
		t.Fatalf("objects: %v", got)
	}
	r := Compare(Running(parse(t, failedRev), parse(t, working), c.lookup), parse(t, failedRev))
	if len(r.Changes) != 1 || r.Changes[0].Name != "worker" {
		t.Fatalf("only the worker is still to change: %+v", r.Changes)
	}
}

// An object that cannot be read is taken as the working revision left it, so
// the preview shows a change that may be in place rather than hide one.
func TestRunningWhenTheClusterCannotBeRead(t *testing.T) {
	got := names(Running(parse(t, failedRev), parse(t, working), cluster{}.lookup))
	if image(got["Deployment/proxy"]) != "registry.example.com/proxy:1.0.0" || got["ConfigMap/dropped"] == nil || got["ConfigMap/added"] != nil {
		t.Fatalf("got %v", got)
	}
}

func TestMatches(t *testing.T) {
	r := parse(t, working)[0]
	l := live(t, working, "Deployment", "proxy")
	if !Matches(l, r) {
		t.Fatal("defaults, status and a normalised quantity are not differences")
	}
	l2 := live(t, failedRev, "Deployment", "proxy")
	if Matches(l2, r) {
		t.Fatal("another image and checksum are")
	}
	// Numbers compare by value whatever their Go type.
	if !subset(float64(8080), int64(8080)) || subset(float64(8080), int64(8081)) || !subset("", nil) || !subset([]any{}, nil) {
		t.Fatal("scalars")
	}
}
