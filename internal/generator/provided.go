package generator

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

// Shared is a credential several services read, as the chart registers it: its
// key in platform-secrets, and the Secret and key it has in an install where
// each service reads its own Secret.
type Shared struct {
	Key, Secret, SecretKey string
	// Random says the chart makes it of Length random characters.
	Random bool
	Length int
}

var (
	registryRow = regexp.MustCompile(`(?m)^([A-Z0-9_]+): \{legacyName: ([a-z0-9.-]+), legacyKey: ([A-Za-z0-9_.-]+)([^}\n]*)\}`)
	rowGenerate = regexp.MustCompile(`generate: (random|install)\b`)
	rowLength   = regexp.MustCompile(`length: (\d+)`)
)

// Registry reads the chart's shared credentials from its template helpers.
func Registry(helpers string) []Shared {
	var out []Shared
	for _, m := range registryRow.FindAllStringSubmatch(helpers, -1) {
		s := Shared{Key: m[1], Secret: m[2], SecretKey: m[3], Random: rowGenerate.MatchString(m[4]), Length: 64}
		if l := rowLength.FindStringSubmatch(m[4]); l != nil {
			s.Length, _ = strconv.Atoi(l[1])
		}
		out = append(out, s)
	}
	return out
}

// Renders is what Provide works from: one install rendered three ways.
type Renders struct {
	// Reads is the install as it will run, where the chart renders no Secret.
	Reads []manifest.Object
	// Generated is the same install with the chart rendering each service's
	// own Secret, which is where the values come from.
	Generated []manifest.Object
	// Shared is the same install with the chart rendering platform-secrets,
	// whose values win for the credentials in Registry.
	Shared   []manifest.Object
	Registry []Shared
	// Supplied are the operator's own values, by Secret and key.
	Supplied map[string]map[string]string
}

// Provided is every Secret an install reads when the chart renders none.
type Provided struct {
	Secrets []Secret
	// Yours are the secret/key pairs only the operator can supply; Optional,
	// the ones of integrations the install may not use.
	Yours, Optional []string
	// NotIncluded are Secrets the workloads name without naming a key, such
	// as pull Secrets and CA bundles.
	NotIncluded []string
}

// optionalSecrets belong to integrations the workloads name whether or not
// the install uses them.
var optionalSecrets = []string{"openai-secrets", "resend-secrets"}

// lkgKey caches config sync's last snapshot. It is an AES-256 key, and the
// chart leaves it to whoever owns the service's Secret.
const lkgKey = "CONFIG_SYNC_LKG_KEY"

// derivable is the shortest generated value that is safe to look for inside
// another one.
const derivable = 16

// Provide works out every Secret and key the install's workloads read, with a
// value for each: the one in the namespace, else the operator's, else the one
// the chart would have made. Values that carry another one, such as a
// connection string with its password, follow the one that is kept.
func Provide(ctx context.Context, r Renders, live Lookup) (*Provided, error) {
	reads := secretReads(r.Reads)
	for name, kv := range r.Supplied {
		if _, ok := reads.keys[name]; !ok {
			for k := range kv {
				return nil, fmt.Errorf("the install reads no Secret %s, so a value for %s/%s has no use; check the name", name, name, k)
			}
		}
	}
	made := renderedSecrets(r.Generated)
	settled := map[string]map[string]string{}
	settle := func(name, key, value string) {
		if settled[name] == nil {
			settled[name] = map[string]string{}
		}
		settled[name][key] = value
	}
	shared := renderedSecrets(r.Shared)[Store].data
	for _, s := range r.Registry {
		if v := shared[s.Key]; v != "" {
			settle(s.Secret, s.SecretKey, v)
		}
	}
	for name, kv := range r.Supplied {
		for k, v := range kv {
			settle(name, k, v)
		}
	}
	inUse := map[string]map[string]string{}
	for name := range reads.keys {
		if live == nil {
			break
		}
		s, err := live(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("reading Secret %s: %w", name, err)
		}
		if s == nil {
			continue
		}
		inUse[name] = decode(s)
		for k, v := range inUse[name] {
			settle(name, k, v)
		}
	}
	follow(made, settled)

	out := &Provided{NotIncluded: slices.Clone(reads.pull)}
	for _, name := range sortedNames(reads.keys) {
		s := Secret{Name: name, Type: corev1.SecretTypeOpaque, Owner: Absent, Data: map[string]string{}}
		if m, ok := made[name]; ok {
			s.Type = m.kind
		}
		current, exists := inUse[name]
		if exists {
			s.Owner, s.Live = External, sortedKeys(current)
		}
		if exists && s.Type == corev1.SecretTypeTLS {
			// A certificate, its key and its CA are issued together.
			s.Data = current
			for _, k := range sortedKeys(made[name].data) {
				if current[k] == "" {
					s.Missing = append(s.Missing, k)
				}
			}
			out.Secrets = append(out.Secrets, s)
			continue
		}
		for k, v := range made[name].data {
			s.Data[k] = v
		}
		for k, v := range settled[name] {
			s.Data[k] = v
		}
		for _, k := range reads.keys[name] {
			if s.Data[k] != "" {
				continue
			}
			v, err := fill(name, k, r.Registry)
			if err != nil {
				return nil, err
			}
			ref := name + "/" + k
			switch {
			case v != "":
				s.Data[k] = v
			case slices.Contains(optionalSecrets, name):
				out.Optional = append(out.Optional, ref)
			default:
				out.Yours = append(out.Yours, ref)
			}
		}
		switch {
		case len(s.Data) > 0:
			out.Secrets = append(out.Secrets, s)
		case len(reads.keys[name]) == 0:
			out.NotIncluded = append(out.NotIncluded, name)
		}
	}
	sort.Strings(out.NotIncluded)
	out.NotIncluded = slices.Compact(out.NotIncluded)
	return out, nil
}

// fill makes a value no render did: the config-sync cache key, and a shared
// credential the chart makes at random but did not for these values.
func fill(name, key string, registry []Shared) (string, error) {
	if key == lkgKey {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", fmt.Errorf("reading random bytes: %w", err)
		}
		return base64.StdEncoding.EncodeToString(b), nil
	}
	for _, s := range registry {
		if s.Secret == name && s.SecretKey == key && s.Random {
			return alnum(s.Length)
		}
	}
	return "", nil
}

// follow rewrites the made values that equal or carry one that settled
// replaces, so that copies and connection strings keep matching it.
func follow(made map[string]renderedSecret, settled map[string]map[string]string) {
	for name, kv := range settled {
		for k, v := range kv {
			was := made[name].data[k]
			if len(was) < derivable || was == v {
				continue
			}
			for _, m := range made {
				for mk, mv := range m.data {
					switch {
					case mv == was:
						m.data[mk] = v
					case strings.Contains(mv, "://"):
						m.data[mk] = strings.ReplaceAll(mv, was, url.QueryEscape(v))
					default:
						m.data[mk] = strings.ReplaceAll(mv, was, v)
					}
				}
			}
		}
	}
}

type renderedSecret struct {
	kind corev1.SecretType
	data map[string]string
}

func renderedSecrets(objs []manifest.Object) map[string]renderedSecret {
	out := map[string]renderedSecret{}
	for _, o := range objs {
		if o.Kind() != "Secret" {
			continue
		}
		kind, _ := o["type"].(string)
		if kind == "" {
			kind = string(corev1.SecretTypeOpaque)
		}
		out[o.Name()] = renderedSecret{kind: corev1.SecretType(kind), data: objectData(o)}
	}
	return out
}

// reads is every Secret the objects name: the keys they read from each, none
// for one they only load or mount whole, and the pull Secrets.
type reads struct {
	keys map[string][]string
	pull []string
}

// secretReads leaves out the Secrets the release renders even so, and the
// ones its hook Jobs make in the cluster, whose names are in the hooks' env.
func secretReads(objs []manifest.Object) reads {
	r := reads{keys: map[string][]string{}}
	ours := map[string]bool{}
	for _, o := range objs {
		if o.Kind() == "Secret" {
			ours[o.Name()] = true
		}
		meta, _ := o["metadata"].(map[string]any)
		ann, _ := meta["annotations"].(map[string]any)
		if ann["helm.sh/hook"] != nil {
			walk(map[string]any(o), func(m map[string]any) {
				env, _ := m["env"].([]any)
				for _, e := range env {
					if em, _ := e.(map[string]any); em != nil {
						if v, _ := em["value"].(string); v != "" {
							ours[v] = true
						}
					}
				}
			})
		}
	}
	add := func(v any, key string) {
		name, _ := v.(string)
		if name == "" || ours[name] {
			return
		}
		have := r.keys[name]
		if key != "" && !slices.Contains(have, key) {
			have = append(have, key)
		}
		r.keys[name] = have
	}
	for _, o := range objs {
		walk(map[string]any(o), func(m map[string]any) {
			if ref, _ := m["secretKeyRef"].(map[string]any); ref != nil {
				key, _ := ref["key"].(string)
				add(ref["name"], key)
			}
			if ref, _ := m["secretRef"].(map[string]any); ref != nil {
				add(ref["name"], "")
			}
			add(m["secretName"], "")
			certs, _ := m["certificateRefs"].([]any)
			for _, c := range certs {
				if cm, _ := c.(map[string]any); cm != nil {
					add(cm["name"], "")
				}
			}
			pull, _ := m["imagePullSecrets"].([]any)
			for _, p := range pull {
				if pm, _ := p.(map[string]any); pm != nil {
					if name, _ := pm["name"].(string); name != "" {
						r.pull = append(r.pull, name)
					}
				}
			}
		})
	}
	for name := range r.keys {
		sort.Strings(r.keys[name])
	}
	return r
}

// walk calls f on every map in v.
func walk(v any, f func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		f(x)
		for _, e := range x {
			walk(e, f)
		}
	case []any:
		for _, e := range x {
			walk(e, f)
		}
	}
}

func sortedNames(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
