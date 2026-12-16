package probe

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func vals(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestImage(t *testing.T) {
	for _, tc := range []struct{ version, values, want string }{
		{"0.24.0", "", DefaultRegistry + "/ntctl:v0.24.0"},
		{"v0.24.0", "", DefaultRegistry + "/ntctl:v0.24.0"},
		{"0.24.0", "global: {imageRegistry: registry.example.com/nt/}", "registry.example.com/nt/ntctl:v0.24.0"},
		{"dev", "", ""},
		{"v0.24.1-0.20261216120000-abcdef123456", "", ""},
	} {
		if got := Image(tc.version, vals(t, tc.values)); got != tc.want {
			t.Errorf("Image(%q, %q) = %q, want %q", tc.version, tc.values, got, tc.want)
		}
	}
}

func TestPullSecrets(t *testing.T) {
	for _, tc := range []struct{ values, want string }{
		{"", "gcr-secret"},
		{"global: {imagePullSecrets: []}", "gcr-secret"},
		{`global: {imagePullSecrets: ""}`, "gcr-secret"},
		{"global: {imagePullSecrets: [none]}", ""},
		{"global: {imagePullSecrets: [a, {name: b}]}", "a,b"},
		{"global: {imagePullSecrets: mirror-key}", "mirror-key"},
	} {
		got := SpecFor(vals(t, tc.values), "img", nil).PullSecrets
		if strings.Join(got, ",") != tc.want {
			t.Errorf("%s: pull secrets = %v, want %q", tc.values, got, tc.want)
		}
	}
}

func TestSpecFor(t *testing.T) {
	s := SpecFor(vals(t, `
global:
  proxy:
    enabled: true
    httpProxy: http://proxy.example.com:3128
    httpsProxy: http://user:pw@proxy.example.com:3128
    noProxy: "10.0.0.0/8, .corp.example.com"
  customCaCert: {key: bundle.pem}
  controlPlane: {caSecretName: cp-ca}
  nodeSelector: {pool: nt}
  tolerations: [{key: dedicated, operator: Equal, value: nt, effect: NoSchedule}]
  hostAliases: [{ip: 192.0.2.10, hostnames: [config-sync.example.com]}]
  affinity:
    nodeAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        nodeSelectorTerms: [{matchExpressions: [{key: zone, operator: In, values: [a]}]}]
`), "img", []string{"a:443"})
	env := map[string]string{}
	for _, e := range s.Env {
		env[e.Name] = e.Value
	}
	if env["HTTPS_PROXY"] != "http://user:pw@proxy.example.com:3128" || env["https_proxy"] != env["HTTPS_PROXY"] ||
		!strings.HasPrefix(env["NO_PROXY"], "10.0.0.0/8,.corp.example.com,localhost") || !strings.Contains(env["no_proxy"], ".svc") {
		t.Errorf("env = %v", env)
	}
	if s.CASecret != "cp-ca" || s.CAKey != "bundle.pem" {
		t.Errorf("CA = %s/%s", s.CASecret, s.CAKey)
	}
	if s.NodeSelector["pool"] != "nt" || len(s.Tolerations) != 1 || s.Tolerations[0].Value != "nt" ||
		len(s.HostAliases) != 1 || s.HostAliases[0].IP != "192.0.2.10" || s.Affinity == nil || s.Affinity.NodeAffinity == nil {
		t.Errorf("scheduling = %+v", s)
	}

	off := SpecFor(vals(t, "global: {proxy: {enabled: false, httpsProxy: http://p:1}}"), "img", nil)
	if len(off.Env) != 0 || off.CASecret != "" {
		t.Errorf("proxy off still sets %v / %s", off.Env, off.CASecret)
	}
	custom := SpecFor(vals(t, "global: {customCaCert: {enabled: true, secretName: corp-ca}, controlPlane: {caSecretName: cp-ca}}"), "img", nil)
	if custom.CASecret != "corp-ca" || custom.CAKey != "ca.crt" {
		t.Errorf("customCaCert does not win: %s/%s", custom.CASecret, custom.CAKey)
	}
}
