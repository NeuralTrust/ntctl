// Package diff compares two rendered manifests the way an operator needs to
// see them before an upgrade or a rollback: what is added, removed or
// changed, and which changes Kubernetes cannot apply in place. Secret values
// are compared but never shown.
//
// The blocking rules match the chart's own render-diff gate, so a change the
// chart's CI calls breaking is one ntctl refuses to apply silently.
package diff

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"reflect"
	"sort"
	"strings"

	"github.com/pmezard/go-difflib/difflib"
	"sigs.k8s.io/yaml"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

// dataKinds hold data that is lost when the object is deleted.
var dataKinds = map[string]bool{"Secret": true, "PersistentVolumeClaim": true, "StatefulSet": true}

// immutable lists fields Kubernetes rejects changes to, by kind.
var immutable = map[string][][]string{
	"Deployment":            {{"spec", "selector"}},
	"DaemonSet":             {{"spec", "selector"}},
	"StatefulSet":           {{"spec", "selector"}, {"spec", "serviceName"}, {"spec", "volumeClaimTemplates"}},
	"PersistentVolumeClaim": {{"spec", "storageClassName"}, {"spec", "accessModes"}},
}

// volatile labels change with every chart release and say nothing about the
// workload.
var volatile = map[string]bool{"helm.sh/chart": true, "app.kubernetes.io/version": true}

// Op is what happens to a resource.
type Op string

// Operations.
const (
	Added   Op = "added"
	Removed Op = "removed"
	Changed Op = "changed"
)

// Change is one resource that differs.
type Change struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Op   Op     `json:"op"`
	// Blocking says why Kubernetes cannot apply the change in place, or why
	// it loses data. Empty when the change is safe.
	Blocking []string `json:"blocking,omitempty"`
	// Kept says a removed resource carries helm.sh/resource-policy: keep, so
	// Helm leaves it in the cluster, no longer managed by the release.
	Kept bool `json:"kept,omitempty"`
	// Unread says a removed Secret is named by nothing: no other object of
	// either release, nor any object outside it the check could see.
	Unread bool `json:"unread,omitempty"`
	// Secret keys added, removed or with a new value. Values are never kept.
	SecretKeys *SecretKeys `json:"secretKeys,omitempty"`
	// Images are the containers whose image changes.
	Images []ImageChange `json:"images,omitempty"`
	// Restarts lists the pod-template annotations and labels that change
	// when nothing else in the resource does, such as a checksum/ annotation
	// following a Secret: the summary otherwise omits them, yet the pods roll.
	Restarts []string `json:"restarts,omitempty"`
	// Unified is the diff of the resource, with Secret values hidden.
	Unified string `json:"-"`
}

// ImageChange is one container's image before and after.
type ImageChange struct {
	Container string `json:"container"`
	From      string `json:"from"`
	To        string `json:"to"`
}

// String names the image once and shows the tag change, or both references
// when the repository changes too.
func (i ImageChange) String() string {
	fr, ft := splitImage(i.From)
	tr, tt := splitImage(i.To)
	if fr != tr {
		return i.From + " → " + i.To
	}
	return path.Base(fr) + " " + ft + " → " + tt
}

// SecretKeys summarises a Secret's change by key.
type SecretKeys struct {
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Changed []string `json:"changed,omitempty"`
	// Unread are the removed keys no workload of the target release reads,
	// and Empty those that held an empty value: dropping either is safe.
	Unread []string `json:"unread,omitempty"`
	Empty  []string `json:"empty,omitempty"`
}

// Result is every change between two manifests.
type Result struct {
	Changes []Change `json:"changes"`
}

// Blocking returns the changes that cannot be applied safely.
func (r Result) Blocking() []Change {
	var out []Change
	for _, c := range r.Changes {
		if len(c.Blocking) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// Empty reports whether nothing changes.
func (r Result) Empty() bool { return len(r.Changes) == 0 }

// Referrer names an object outside the release that still uses the Secret
// called name, such as an operator's own Gateway serving the release's
// certificate, or returns "" when none does.
type Referrer func(name string) string

// Compare returns what changes when a release goes from one manifest to the
// other.
func Compare(from, to []manifest.Object) Result { return CompareUsing(from, to, nil) }

// CompareUsing is Compare, with outside naming what in the cluster still uses
// a Secret the release stops rendering. A removed Secret named by nothing in
// either release, nor by outside, is safe to drop: it holds nothing anything
// reads. Without outside, every removed Secret the releases do not name still
// blocks, since nothing beyond the manifests was checked.
func CompareUsing(from, to []manifest.Object, outside Referrer) Result {
	a, b := index(from), index(to)
	reads := readers(to)
	var res Result
	for _, k := range sortedKeys(a, b) {
		oldObj, inOld := a[k]
		newObj, inNew := b[k]
		kind, name := oldObj.Kind(), oldObj.Name()
		if !inOld {
			kind, name = newObj.Kind(), newObj.Name()
		}
		c := Change{Kind: kind, Name: name}
		switch {
		case !inOld:
			c.Op = Added
		case !inNew:
			c.Op = Removed
			switch {
			case kept(oldObj):
				c.Kept = true
			case kind == "Secret":
				switch by := namedBy(name, k, from, to); {
				case by != "":
					c.Blocking = append(c.Blocking, fmt.Sprintf("removing a Secret deletes what it holds, and %s names it", by))
				case outside == nil:
					c.Blocking = append(c.Blocking, "removing a Secret deletes what it holds")
				default:
					if by := outside(name); by != "" {
						c.Blocking = append(c.Blocking, fmt.Sprintf("removing a Secret deletes what it holds, and %s still references it", by))
					} else {
						c.Unread = true
					}
				}
			case dataKinds[kind]:
				c.Blocking = append(c.Blocking, fmt.Sprintf("removing a %s deletes what it holds", kind))
			}
		default:
			on, nn := normalise(oldObj), normalise(newObj)
			var keys *SecretKeys
			if kind == "Secret" {
				keys = secretKeys(oldObj, newObj)
			}
			if reflect.DeepEqual(on, nn) && keys == nil {
				c.Restarts = templateMeta(oldObj, newObj)
				if len(c.Restarts) == 0 {
					continue
				}
			}
			c.Op = Changed
			c.SecretKeys = keys
			c.Images = images(oldObj, newObj)
			// A key the target release no longer reads is safe to drop: the
			// chart moved it elsewhere or stopped needing it. So is an empty
			// one: an optional reference then leaves the variable unset
			// instead of empty, which no service tells apart.
			if keys != nil {
				old := secretValues(oldObj)
				for _, k := range keys.Removed {
					if old[k] == emptyHash {
						keys.Empty = append(keys.Empty, k)
					} else if by := reads(name, k); by != "" {
						c.Blocking = append(c.Blocking, fmt.Sprintf("removes Secret key %s, which %s still reads", k, by))
					} else {
						keys.Unread = append(keys.Unread, k)
					}
				}
			}
			for _, path := range immutable[kind] {
				if !reflect.DeepEqual(dig(on, path), dig(nn, path)) {
					c.Blocking = append(c.Blocking, strings.Join(path, ".")+" is immutable; Kubernetes rejects the change")
				}
			}
			c.Unified = unified(on, nn)
		}
		res.Changes = append(res.Changes, c)
	}
	return res
}

// Components returns each image whose version changes, once however many
// workloads run it: what an upgrade moves, independent of how many releases
// it spans. Images of added or removed workloads are not counted.
func (r Result) Components() []ImageChange {
	seen := map[string]bool{}
	var out []ImageChange
	for _, c := range r.Changes {
		for _, i := range c.Images {
			k := i.From + " " + i.To
			if !seen[k] {
				seen[k] = true
				out = append(out, ImageChange{From: i.From, To: i.To})
			}
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].String() < out[b].String() })
	return out
}

// Print writes a summary grouped by kind, the blocking changes, and with
// full set, each changed resource's diff.
func (r Result) Print(w io.Writer, full bool) {
	if r.Empty() {
		fmt.Fprintln(w, "No resource changes.")
		return
	}
	if comps := r.Components(); len(comps) > 0 {
		fmt.Fprintln(w, "Image versions:")
		for _, i := range comps {
			fmt.Fprintf(w, "  %s\n", i)
		}
		fmt.Fprintln(w)
	}
	counts := map[Op]int{}
	for _, c := range r.Changes {
		counts[c.Op]++
	}
	fmt.Fprintf(w, "%d added, %d changed, %d removed:\n", counts[Added], counts[Changed], counts[Removed])
	mark := map[Op]string{Added: "+", Changed: "~", Removed: "-"}
	for _, c := range r.Changes {
		line := fmt.Sprintf("  %s %s/%s", mark[c.Op], c.Kind, c.Name)
		if k := c.SecretKeys; k != nil {
			line += " (" + k.String() + ")"
		}
		if len(c.Images) > 0 {
			var parts []string
			for _, i := range c.Images {
				parts = append(parts, i.String())
			}
			line += "  " + strings.Join(parts, ", ")
		}
		if len(c.Restarts) > 0 {
			line += "  (pods restart: " + strings.Join(c.Restarts, ", ") + ")"
		}
		if c.Kept {
			line += "  (kept in the cluster, no longer managed)"
		}
		if c.Unread {
			line += "  (read by nothing)"
		}
		if len(c.Blocking) > 0 {
			line += "  BLOCKING"
		}
		fmt.Fprintln(w, line)
	}
	if b := r.Blocking(); len(b) > 0 {
		fmt.Fprintln(w, "\nChanges that cannot be applied safely:")
		for _, c := range b {
			for _, why := range c.Blocking {
				fmt.Fprintf(w, "  %s/%s: %s\n", c.Kind, c.Name, why)
			}
		}
	}
	if !full {
		return
	}
	for _, c := range r.Changes {
		if c.Unified != "" {
			fmt.Fprintf(w, "\n--- %s/%s\n%s", c.Kind, c.Name, c.Unified)
		}
	}
}

func (k *SecretKeys) String() string {
	var parts []string
	if len(k.Added) > 0 {
		parts = append(parts, "keys added: "+strings.Join(k.Added, ", "))
	}
	if len(k.Removed) > 0 {
		removed := "keys removed: " + strings.Join(k.Removed, ", ")
		switch len(k.Removed) {
		case len(k.Unread):
			removed += ", read by nothing"
		case len(k.Empty):
			removed += ", all empty"
		case len(k.Unread) + len(k.Empty):
			removed += ", empty or read by nothing"
		}
		parts = append(parts, removed)
	}
	if len(k.Changed) > 0 {
		parts = append(parts, "new values: "+strings.Join(k.Changed, ", "))
	}
	return strings.Join(parts, "; ")
}

// images lists the containers, init containers included, whose image differs
// between two versions of a workload.
func images(a, b manifest.Object) []ImageChange {
	before := containerImages(a)
	var out []ImageChange
	for _, ci := range containerImages(b) {
		for _, old := range before {
			if old.Container == ci.Container && old.To != ci.To {
				out = append(out, ImageChange{Container: ci.Container, From: old.To, To: ci.To})
			}
		}
	}
	return out
}

// templateMeta returns the pod-template annotation and label keys that
// differ between two versions of a workload, sorted. Kubernetes rolls the
// pods on any of them, checksums and chart labels included.
func templateMeta(a, b manifest.Object) []string {
	var out []string
	for _, field := range []string{"annotations", "labels"} {
		path := []string{"spec", "template", "metadata", field}
		x, _ := dig(map[string]any(a), path).(map[string]any)
		y, _ := dig(map[string]any(b), path).(map[string]any)
		for k, v := range y {
			if w, ok := x[k]; !ok || !reflect.DeepEqual(v, w) {
				out = append(out, k)
			}
		}
		for k := range x {
			if _, ok := y[k]; !ok {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// containerImages returns each container's image in To.
func containerImages(o manifest.Object) []ImageChange {
	spec := o.PodSpec()
	var out []ImageChange
	for _, field := range []string{"initContainers", "containers"} {
		list, _ := spec[field].([]any)
		for _, c := range list {
			m, _ := c.(map[string]any)
			name, _ := m["name"].(string)
			img, _ := m["image"].(string)
			if img != "" {
				out = append(out, ImageChange{Container: name, To: img})
			}
		}
	}
	return out
}

// splitImage splits a reference into repository and tag (or digest).
func splitImage(ref string) (repo, tag string) {
	if i := strings.LastIndex(ref, "@"); i >= 0 {
		return ref[:i], ref[i+1:]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i], ref[i+1:]
	}
	return ref, "latest"
}

// readers returns, for a Secret key, the first workload in objs that reads
// it, or "" when none does: through secretKeyRef, through envFrom unless the
// container sets that variable itself, or through a secret volume.
func readers(objs []manifest.Object) func(secret, key string) string {
	type source struct {
		by     string
		prefix string
		own    map[string]bool
		keys   map[string]bool // nil: every key
	}
	refs := map[string][]source{}
	for _, o := range objs {
		spec := o.PodSpec()
		if spec == nil {
			continue
		}
		by := o.Kind() + "/" + o.Name()
		for _, v := range list(spec["volumes"]) {
			if name, _ := dig(v, []string{"secret", "secretName"}).(string); name != "" {
				refs[name] = append(refs[name], source{by: by, keys: itemKeys(dig(v, []string{"secret", "items"}))})
			}
			for _, p := range list(dig(v, []string{"projected", "sources"})) {
				if name, _ := dig(p, []string{"secret", "name"}).(string); name != "" {
					refs[name] = append(refs[name], source{by: by, keys: itemKeys(dig(p, []string{"secret", "items"}))})
				}
			}
		}
		for _, field := range []string{"initContainers", "containers"} {
			for _, c := range list(spec[field]) {
				own := map[string]bool{}
				for _, e := range list(dig(c, []string{"env"})) {
					n, _ := dig(e, []string{"name"}).(string)
					own[n] = true
					if name, _ := dig(e, []string{"valueFrom", "secretKeyRef", "name"}).(string); name != "" {
						k, _ := dig(e, []string{"valueFrom", "secretKeyRef", "key"}).(string)
						refs[name] = append(refs[name], source{by: by, keys: map[string]bool{k: true}})
					}
				}
				for _, e := range list(dig(c, []string{"envFrom"})) {
					if name, _ := dig(e, []string{"secretRef", "name"}).(string); name != "" {
						prefix, _ := dig(e, []string{"prefix"}).(string)
						refs[name] = append(refs[name], source{by: by, prefix: prefix, own: own})
					}
				}
			}
		}
	}
	return func(secret, key string) string {
		for _, s := range refs[secret] {
			switch {
			case s.own != nil && s.own[s.prefix+key]:
			case s.keys == nil || s.keys[key]:
				return s.by
			}
		}
		return ""
	}
}

// namedBy returns the first object, other than the one keyed self, whose spec,
// data or annotations hold the exact string name, or "". It is deliberately
// wider than readers: a Secret is used through env and volumes, but also
// through imagePullSecrets, an Ingress's tls.secretName, a Gateway's
// certificateRefs, a cert-manager Certificate's secretName, or a name a
// program looks up itself. Any mention keeps the Secret's removal blocking.
func namedBy(name, self string, sets ...[]manifest.Object) string {
	for _, objs := range sets {
		for _, o := range objs {
			if key(o) == self {
				continue
			}
			for k, v := range o {
				if k == "metadata" {
					v = dig(v, []string{"annotations"})
				}
				if mentions(v, name) {
					return o.Kind() + "/" + o.Name()
				}
			}
		}
	}
	return ""
}

// mentions reports whether any string in v, a key or a value, is s.
func mentions(v any, s string) bool {
	switch t := v.(type) {
	case string:
		return t == s
	case map[string]any:
		for k, x := range t {
			if k == s || mentions(x, s) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if mentions(x, s) {
				return true
			}
		}
	}
	return false
}

// itemKeys returns the keys a volume's items select, or nil when it has none
// and so mounts every key.
func itemKeys(items any) map[string]bool {
	l := list(items)
	if len(l) == 0 {
		return nil
	}
	out := map[string]bool{}
	for _, it := range l {
		if k, _ := dig(it, []string{"key"}).(string); k != "" {
			out[k] = true
		}
	}
	return out
}

func list(v any) []any { l, _ := v.([]any); return l }

// kept reports whether Helm leaves the object in place when the release stops
// rendering it. Helm's upgrade compares the annotation exactly, so this does
// too.
func kept(o manifest.Object) bool {
	p, _ := dig(map[string]any(o), []string{"metadata", "annotations", "helm.sh/resource-policy"}).(string)
	return p == "keep"
}

func key(o manifest.Object) string {
	ns, _ := dig(map[string]any(o), []string{"metadata", "namespace"}).(string)
	return o.Kind() + "/" + ns + "/" + o.Name()
}

func index(objs []manifest.Object) map[string]manifest.Object {
	out := make(map[string]manifest.Object, len(objs))
	for _, o := range objs {
		out[key(o)] = o
	}
	return out
}

func sortedKeys(a, b map[string]manifest.Object) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range []map[string]manifest.Object{a, b} {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// normalise returns a copy without volatile labels or checksum annotations,
// and with Secret values replaced, so only meaningful changes remain.
func normalise(o manifest.Object) map[string]any {
	out, _ := strip(deepCopy(map[string]any(o))).(map[string]any)
	if o.Kind() == "Secret" {
		for _, field := range []string{"data", "stringData"} {
			if d, ok := out[field].(map[string]any); ok {
				for k := range d {
					d[k] = "(hidden)"
				}
			}
		}
	}
	return out
}

func strip(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, c := range t {
			if volatile[k] || strings.HasPrefix(k, "checksum/") {
				delete(t, k)
				continue
			}
			t[k] = strip(c)
		}
	case []any:
		for i := range t {
			t[i] = strip(t[i])
		}
	}
	return v
}

// secretKeys compares two Secrets by key and value hash, merging data and
// stringData as the API server does. It returns nil when nothing differs.
func secretKeys(a, b manifest.Object) *SecretKeys {
	av, bv := secretValues(a), secretValues(b)
	k := &SecretKeys{}
	for name, h := range bv {
		old, ok := av[name]
		switch {
		case !ok:
			k.Added = append(k.Added, name)
		case old != h:
			k.Changed = append(k.Changed, name)
		}
	}
	for name := range av {
		if _, ok := bv[name]; !ok {
			k.Removed = append(k.Removed, name)
		}
	}
	if len(k.Added)+len(k.Removed)+len(k.Changed) == 0 {
		return nil
	}
	sort.Strings(k.Added)
	sort.Strings(k.Removed)
	sort.Strings(k.Changed)
	return k
}

func secretValues(o manifest.Object) map[string]string {
	out := map[string]string{}
	if d, ok := o["data"].(map[string]any); ok {
		for k, v := range d {
			s, _ := v.(string)
			raw, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				raw = []byte(s)
			}
			out[k] = hash(raw)
		}
	}
	if d, ok := o["stringData"].(map[string]any); ok {
		for k, v := range d {
			s, _ := v.(string)
			out[k] = hash([]byte(s))
		}
	}
	return out
}

var emptyHash = hash(nil)

func hash(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func unified(a, b map[string]any) string {
	ay, err1 := yaml.Marshal(a)
	by, err2 := yaml.Marshal(b)
	if err1 != nil || err2 != nil {
		return ""
	}
	out, err := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
		A: difflib.SplitLines(string(ay)), B: difflib.SplitLines(string(by)),
		FromFile: "current", ToFile: "target", Context: 3,
	})
	if err != nil {
		return ""
	}
	return out
}

func dig(v any, path []string) any {
	for _, p := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}

func deepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, c := range t {
			out[k] = deepCopy(c)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, c := range t {
			out[i] = deepCopy(c)
		}
		return out
	}
	return v
}
