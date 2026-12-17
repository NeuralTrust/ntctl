package diff

import (
	"encoding/base64"
	"math"
	"strconv"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

// Lookup reads an object from the cluster. It returns the live object, or nil
// when the cluster has none by that name; known is false when the object
// could not be read at all.
type Lookup func(o manifest.Object) (live manifest.Object, known bool)

// Running returns what is most likely running after a failed revision, one
// object at a time, so a preview compares against the cluster rather than
// against a stored manifest that may never have been applied. failed is the
// failed revision's manifest and working that of the last revision that
// worked (nil when none did).
//
// Where the two agree, that object is running. Where they differ, the live
// object decides: the failed revision's version when the cluster holds it,
// and otherwise the working one's. An object only the failed revision added
// counts when it exists, and one it removed when it still exists. When an
// object cannot be read, the working revision's version is assumed: the
// preview then shows a change that may already be in place, never hides one.
func Running(failed, working []manifest.Object, live Lookup) []manifest.Object {
	a, b := index(working), index(failed)
	var out []manifest.Object
	for _, k := range sortedKeys(a, b) {
		w, inW := a[k]
		f, inF := b[k]
		switch {
		case inW && inF:
			if same(w, f) {
				out = append(out, w)
				continue
			}
			if l, known := live(f); known && l != nil && Matches(l, f) && !Matches(l, w) {
				out = append(out, f)
			} else {
				out = append(out, w)
			}
		case inF:
			if l, known := live(f); known && l != nil {
				out = append(out, f)
			}
		default:
			if l, known := live(w); !known || l != nil {
				out = append(out, w)
			}
		}
	}
	return out
}

// same reports whether two renders of an object are the same, Secret
// values included.
func same(a, b manifest.Object) bool {
	return Matches(a, b) && Matches(b, a)
}

// Matches reports whether the live object holds everything rendered sets: the
// fields the API server adds or defaults are ignored, quantities and numbers
// compare by value, and a Secret's stringData by its encoded data.
func Matches(live, rendered manifest.Object) bool {
	l, r := map[string]any(live), map[string]any(rendered)
	if rendered.Kind() == "Secret" {
		l, r = secretData(l), secretData(r)
	}
	for k, rv := range r {
		switch k {
		case "status":
			continue
		case "metadata":
			for _, f := range []string{"labels", "annotations"} {
				if !subset(dig(rv, []string{f}), dig(l[k], []string{f})) {
					return false
				}
			}
			continue
		}
		if !subset(rv, l[k]) {
			return false
		}
	}
	return true
}

// secretData returns a copy of a Secret with stringData folded into data, as
// the API server stores it.
func secretData(o map[string]any) map[string]any {
	sd, ok := o["stringData"].(map[string]any)
	if !ok {
		return o
	}
	out := make(map[string]any, len(o))
	for k, v := range o {
		out[k] = v
	}
	data := map[string]any{}
	if d, ok := o["data"].(map[string]any); ok {
		for k, v := range d {
			data[k] = v
		}
	}
	for k, v := range sd {
		s, _ := v.(string)
		data[k] = base64.StdEncoding.EncodeToString([]byte(s))
	}
	out["data"] = data
	delete(out, "stringData")
	return out
}

// subset reports whether live holds what rendered sets. An empty rendered
// value matches a field the server leaves out.
func subset(rendered, live any) bool {
	switch r := rendered.(type) {
	case nil:
		return true
	case map[string]any:
		l, _ := live.(map[string]any)
		for k, v := range r {
			if !subset(v, l[k]) {
				return false
			}
		}
		return true
	case []any:
		l, _ := live.([]any)
		if len(r) != len(l) {
			return len(r) == 0 && live == nil
		}
		for i := range r {
			if !subset(r[i], l[i]) {
				return false
			}
		}
		return true
	case string:
		if r == "" && live == nil {
			return true
		}
	}
	return scalarEqual(rendered, live)
}

// scalarEqual compares two scalars by value: 1 and 1.0 are equal, and so are
// the quantities "1000m" and "1".
func scalarEqual(a, b any) bool {
	as, aok := scalar(a)
	bs, bok := scalar(b)
	if !aok || !bok {
		return false
	}
	if as == bs {
		return true
	}
	qa, err1 := resource.ParseQuantity(as)
	qb, err2 := resource.ParseQuantity(bs)
	return err1 == nil && err2 == nil && qa.Cmp(qb) == 0
}

func scalar(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	case int:
		return strconv.Itoa(t), true
	case int32:
		return strconv.FormatInt(int64(t), 10), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e15 {
			return strconv.FormatInt(int64(t), 10), true
		}
		return strconv.FormatFloat(t, 'g', -1, 64), true
	}
	return "", false
}
