package probe

import (
	"encoding/json"
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/NeuralTrust/ntctl/internal/values"
)

// DefaultRegistry is the chart's default registry, where ntctl's image is
// published next to the platform's.
const DefaultRegistry = "europe-west1-docker.pkg.dev/neuraltrust-app-prod/nt-docker"

var release = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)

// Image is the probe image for an ntctl version, pulled the way the chart
// pulls its own: from global.imageRegistry when set. A build that is not a
// release (dev, a pseudo-version) has no published image and returns "".
func Image(version string, vals map[string]any) string {
	if !release.MatchString(version) {
		return ""
	}
	tag := "v" + strings.TrimPrefix(version, "v")
	if mirror, _ := values.Get(vals, "global", "imageRegistry").(string); strings.TrimSpace(mirror) != "" {
		return strings.TrimSuffix(strings.TrimSpace(mirror), "/") + "/ntctl:" + tag
	}
	return DefaultRegistry + "/ntctl:" + tag
}

// extraNoProxy is what the chart always appends to NO_PROXY. The probe dials
// nothing in the cluster, so only the local and metadata entries matter.
var extraNoProxy = []string{"localhost", "127.0.0.1", "::1", ".cluster.local", ".svc",
	"169.254.169.254", "metadata.google.internal", "169.254.170.23", "fd00:ec2::254", "fd00:ec2::23"}

// SpecFor builds the probe pod's settings from a release's values, by the
// chart's rules, so the pod reaches the endpoints as the workloads would.
func SpecFor(vals map[string]any, image string, addrs []string) PodSpec {
	s := PodSpec{Image: image, Addrs: addrs, PullSecrets: pullSecrets(values.Get(vals, "global", "imagePullSecrets"))}
	if on, _ := values.Get(vals, "global", "proxy", "enabled").(bool); on {
		str := func(k string) string { v, _ := values.Get(vals, "global", "proxy", k).(string); return v }
		var no []string
		for _, e := range strings.Split(str("noProxy"), ",") {
			if e = strings.TrimSpace(e); e != "" {
				no = append(no, e)
			}
		}
		noProxy := strings.Join(append(no, extraNoProxy...), ",")
		for _, kv := range [][2]string{{"HTTP_PROXY", str("httpProxy")}, {"HTTPS_PROXY", str("httpsProxy")}, {"NO_PROXY", noProxy}} {
			s.Env = append(s.Env, corev1.EnvVar{Name: kv[0], Value: kv[1]}, corev1.EnvVar{Name: strings.ToLower(kv[0]), Value: kv[1]})
		}
	}
	s.CASecret, s.CAKey = caSecret(vals)
	convert(values.Get(vals, "global", "nodeSelector"), &s.NodeSelector)
	convert(values.Get(vals, "global", "tolerations"), &s.Tolerations)
	convert(values.Get(vals, "global", "affinity"), &s.Affinity)
	convert(values.Get(vals, "global", "hostAliases"), &s.HostAliases)
	return s
}

// pullSecrets resolves global.imagePullSecrets as the chart does for a
// component that sets none of its own: the names listed, else gcr-secret; a
// "none" entry means no pull Secret at all.
func pullSecrets(v any) []string {
	var out []string
	switch x := v.(type) {
	case string:
		if x == "none" {
			return nil
		}
		if x != "" {
			out = append(out, x)
		}
	case []any:
		for _, e := range x {
			name, _ := e.(string)
			if m, ok := e.(map[string]any); ok {
				name, _ = m["name"].(string)
			}
			if name == "none" {
				return nil
			}
			if name != "" {
				out = append(out, name)
			}
		}
	}
	if len(out) == 0 {
		return []string{"gcr-secret"}
	}
	return out
}

// caSecret is the control-plane CA bundle's Secret and key:
// global.customCaCert.secretName when customCaCert is enabled, else
// global.controlPlane.caSecretName.
func caSecret(vals map[string]any) (name, key string) {
	key, _ = values.Get(vals, "global", "customCaCert", "key").(string)
	if key == "" {
		key = "ca.crt"
	}
	if on, _ := values.Get(vals, "global", "customCaCert", "enabled").(bool); on {
		if n, _ := values.Get(vals, "global", "customCaCert", "secretName").(string); strings.TrimSpace(n) != "" {
			return strings.TrimSpace(n), key
		}
	}
	if n, _ := values.Get(vals, "global", "controlPlane", "caSecretName").(string); strings.TrimSpace(n) != "" {
		return strings.TrimSpace(n), key
	}
	return "", ""
}

// convert copies a values subtree into a typed field; a shape that does not
// fit leaves the field empty, as the chart would fail to render it anyway.
func convert(v any, into any) {
	if v == nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, into)
}
