package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/cli"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/NeuralTrust/ntctl/internal/chart"
	"github.com/NeuralTrust/ntctl/internal/helm"
	"github.com/NeuralTrust/ntctl/internal/manifest"
	"github.com/NeuralTrust/ntctl/internal/probe"
	"github.com/NeuralTrust/ntctl/internal/values"
)

// hookJob is the chart's global.preflight hook.
const hookJob = "neuraltrust-platform-preflight"

// TestPreflightHookMatchesPreflight checks that the chart's preflight hook
// plans the same checks as `ntctl preflight` for the same values: the same
// endpoints, the same datastores read from the same values and Secret keys,
// and a pod that reaches them the same way. It needs the chart:
// NTCTL_HOOK_CHART is its directory. The chart's CI runs it, so a chart change
// that adds a connection the hook does not see fails there.
func TestPreflightHookMatchesPreflight(t *testing.T) {
	dir := os.Getenv("NTCTL_HOOK_CHART")
	if dir == "" {
		t.Skip("NTCTL_HOOK_CHART names the neuraltrust-platform chart directory")
	}
	set := func(path string, v any) map[string]any {
		parts := strings.Split(path, ".")
		m := map[string]any{parts[len(parts)-1]: v}
		for i := len(parts) - 2; i >= 0; i-- {
			m = map[string]any{parts[i]: m}
		}
		return m
	}
	merge := func(ms ...map[string]any) map[string]any {
		out := map[string]any{}
		for _, m := range ms {
			out = values.Merge(out, m)
		}
		return out
	}
	shapes := []struct {
		name  string
		files []string
		extra map[string]any
		// nothing: a shape with no endpoint and no datastore to check, so
		// the hook must plan nothing either.
		nothing bool
		// support: the watchdog sends support telemetry to NeuralTrust.
		support bool
	}{
		{name: "hybrid", files: []string{"values-hybrid.yaml.example"}},
		{name: "hybrid, gateway API", files: []string{"values-hybrid.yaml.example", "values-gateway-api.yaml.example"}},
		{name: "hybrid, self-hosted observability", files: []string{"values-hybrid.yaml.example", "values-observability-self-hosted.yaml.example"}},
		{name: "hybrid, reference", files: []string{"values-hybrid.yaml.example", "values-hybrid-reference.yaml.example"}},
		{name: "trustgate", files: []string{"values-trustgate.yaml.example"}},
		{name: "trustguard", files: []string{"values-trustguard.yaml.example"}},
		{name: "dedicated", files: []string{"values-dedicated.yaml.example"}},
		{name: "external", files: []string{"values-external.yaml.example"}},
		{name: "external, TrustGuard only", files: []string{"values-external.yaml.example", "values-external-trustguard-only.yaml.example"}},
		{name: "external, GPU firewall", files: []string{"values-external.yaml.example", "values-dataplane-gpu.yaml.example"}},
		{name: "managed datastores", files: []string{"values-managed-datastores.yaml.example"}},
		{name: "red teaming", files: []string{"values-red-teaming.yaml.example"}, nothing: true},
		{name: "hybrid, TLS Redis with a CA, proxy, private CA, placement", files: []string{"values-hybrid.yaml.example"}, extra: merge(
			set("global.redis.deploy", false), set("global.redis.host", "cache.example.com"), set("global.redis.tls", true),
			set("global.redis.existingSecret", map[string]any{"name": "external-redis"}),
			set("global.redis.caSecret", map[string]any{"name": "redis-ca", "key": "ca.pem"}),
			set("global.proxy", map[string]any{"enabled": true, "httpProxy": "http://proxy.example.com:3128", "httpsProxy": "http://proxy.example.com:3128", "noProxy": "10.0.0.0/8"}),
			set("global.controlPlane.caSecretName", "control-plane-ca"),
			set("global.nodeSelector", map[string]any{"pool": "platform"}),
			set("global.tolerations", []any{map[string]any{"key": "dedicated", "operator": "Equal", "value": "platform", "effect": "NoSchedule"}}),
			set("global.hostAliases", []any{map[string]any{"ip": "192.0.2.10", "hostnames": []any{"databridge.neuraltrust.ai"}}}),
			set("global.imagePullSecrets", []any{"mirror-pull"}),
			set("global.imageRegistry", "registry.example.com/neuraltrust"),
		)},
		{name: "saas, with the addresses its console publishes", files: []string{"values-external.yaml.example"}, extra: set("global.deploymentMode", "saas")},
		{name: "external, support telemetry", files: []string{"values-external.yaml.example"}, support: true, extra: merge(
			set("watchdog.enabled", true),
			set("global.observability.supportTelemetry", map[string]any{"enabled": true, "region": "eu", "enrolment": map[string]any{"existingSecret": "support-enrolment"}}),
		)},
		{name: "hybrid, PostgreSQL IAM", files: []string{"values-hybrid.yaml.example"}, extra: merge(
			set("global.postgresql.authMode", "iam"),
		)},
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			// Loaded for each shape: a render drops the subcharts its values
			// leave out from the chart it is given, for every later one too.
			ch, err := chart.Load(cli.New(), chart.Source{Path: dir})
			if err != nil {
				t.Fatal(err)
			}
			var files []string
			for _, f := range sh.files {
				files = append(files, filepath.Join(dir, f))
			}
			vals, err := values.Files(cli.New(), files)
			if err != nil {
				t.Fatal(err)
			}
			vals = merge(vals, sh.extra, set("global.preflight.enabled", true))
			rendered, err := helm.Render(context.Background(), ch, vals, helm.RenderOptions{Release: "neuraltrust-platform", Namespace: "nt", KubeVersion: "1.34.0"})
			if err != nil {
				t.Fatal(err)
			}
			objs, err := manifest.Parse(rendered)
			if err != nil {
				t.Fatal(err)
			}
			job := findHookJob(t, objs)
			planned := 0
			for _, sc := range []struct {
				name string
				// maximal: every Secret the release does not render holds
				// every variable the families read, so each one a workload
				// loads whole must be mounted. Otherwise it holds none.
				maximal bool
			}{{"Secrets hold every setting", true}, {"Secrets hold only what is referenced", false}} {
				t.Run(sc.name, func(t *testing.T) {
					keys := func(string) []string { return nil }
					if sc.maximal {
						keys = func(string) []string { return manifest.FamilyVars() }
					}
					want := preflightView(vals, objs, keys)
					if sh.support != (len(want.support) > 0) {
						t.Errorf("support telemetry endpoints = %v", want.support)
					}
					planned += len(want.addrs) + len(want.datastores)
					t.Logf("%d endpoints, %d datastores, %d not checked", len(want.addrs), len(want.datastores), len(want.skipped))
					got := hookView(t, job, sc.maximal)
					if d := diffViews(want, got); d != "" {
						t.Errorf("the hook plans other checks than ntctl preflight:\n%s", d)
					}
				})
			}
			switch {
			case sh.nothing && planned > 0:
				t.Errorf("ntctl preflight now plans %d checks for this shape: drop nothing from it", planned)
			case !sh.nothing && planned == 0:
				t.Error("ntctl preflight plans nothing for this shape, so the comparison proves nothing")
			}
		})
	}
}

// view is what a check plans, in a form both sides can be compared in.
type view struct {
	addrs, support, datastores, skipped, pod []string
}

func preflightView(vals map[string]any, objs []manifest.Object, keys manifest.SecretKeys) view {
	var release []manifest.Object
	for _, o := range objs {
		if o.Kind() != "Job" || o.Name() != hookJob {
			release = append(release, o)
		}
	}
	needs := manifest.Analyse(release)
	addrs := needs.Egress
	spec := probe.SpecFor(vals, "image", addrs)
	skipped := spec.AddDatastores(manifest.Datastores(release, keys), func(string) bool { return true })
	source := func(env string) (string, string) {
		for _, e := range spec.Env {
			if e.Name == env && e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
				return e.ValueFrom.SecretKeyRef.Name, e.ValueFrom.SecretKeyRef.Key
			}
		}
		return "", ""
	}
	ca := func(path string) string {
		for _, m := range spec.Mounts {
			if m.MountPath == filepath.Dir(path) {
				for _, v := range spec.Volumes {
					if v.Name == m.Name && v.Secret != nil {
						return v.Secret.SecretName + "/" + v.Secret.Items[0].Key
					}
				}
			}
		}
		return "?" + path
	}
	return view{addrs: sorted(addrs), support: sorted(needs.SupportEgress), datastores: targets(spec.Datastores, source, ca), skipped: sorted(skipped), pod: podSettings(spec)}
}

func hookView(t *testing.T, job manifest.Object, maximal bool) view {
	t.Helper()
	var pod corev1.PodSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any), &pod); err != nil {
		t.Fatal(err)
	}
	c := pod.Containers[0]
	var release string
	for _, e := range c.Env {
		if e.Name == "NTCTL_RELEASE" {
			release = e.Value
		}
	}
	objs, err := manifest.Parse(release)
	if err != nil {
		t.Fatalf("NTCTL_RELEASE: %v", err)
	}
	// The keys a Secret the release does not render is read for one by one,
	// and the credentials of those it renders, exist; with maximal, so does
	// every key the hook mounts.
	referenced := map[string]bool{}
	for _, o := range objs {
		if o.Kind() == "Secret" {
			if d, ok := o["stringData"].(map[string]any); ok {
				for k, v := range d {
					if v == "" {
						referenced[o.Name()+"/"+k] = true
					}
				}
			}
			continue
		}
		var w struct {
			Spec struct {
				Template struct {
					Spec corev1.PodSpec `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o, &w); err != nil {
			continue
		}
		for _, cc := range append(w.Spec.Template.Spec.InitContainers, w.Spec.Template.Spec.Containers...) {
			for _, e := range cc.Env {
				if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
					referenced[e.ValueFrom.SecretKeyRef.Name+"/"+e.ValueFrom.SecretKeyRef.Key] = true
				}
			}
		}
	}
	secrets := t.TempDir()
	for _, m := range c.VolumeMounts {
		secret, ok := strings.CutPrefix(m.MountPath, probe.SecretsDir+"/")
		if !ok {
			continue
		}
		for _, v := range pod.Volumes {
			if v.Name != m.Name || v.Secret == nil {
				continue
			}
			for _, it := range v.Secret.Items {
				if !maximal && !referenced[secret+"/"+it.Key] && !caKey(objs, secret, it.Key) {
					continue
				}
				p := filepath.Join(secrets, secret, it.Path)
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	plan, err := probe.FromRelease(objs, secrets)
	if err != nil {
		t.Fatal(err)
	}
	ca := func(path string) string {
		rel, ok := strings.CutPrefix(path, secrets+"/")
		if !ok {
			return "?" + path
		}
		return rel
	}
	return view{addrs: sorted(plan.Addrs), support: sorted(plan.SupportAddrs), datastores: targets(plan.Datastores, plan.Source, ca), skipped: sorted(plan.Skipped), pod: hookPodSettings(pod)}
}

// caKey reports whether a Secret key is a CA bundle a workload mounts, which
// the hook mounts whatever the Secrets hold.
func caKey(objs []manifest.Object, secret, key string) bool {
	for _, o := range objs {
		for _, v := range podVolumes(o) {
			if v.Secret == nil || v.Secret.SecretName != secret {
				continue
			}
			for _, it := range v.Secret.Items {
				if it.Key == key {
					return true
				}
			}
		}
	}
	return false
}

func podVolumes(o manifest.Object) []corev1.Volume {
	var w struct {
		Spec struct {
			Template struct {
				Spec corev1.PodSpec `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(o, &w)
	return w.Spec.Template.Spec.Volumes
}

func findHookJob(t *testing.T, objs []manifest.Object) manifest.Object {
	t.Helper()
	for _, o := range objs {
		if o.Kind() == "Job" && o.Name() == hookJob {
			return o
		}
	}
	t.Fatalf("the render has no %s Job", hookJob)
	return nil
}

// targets describes each datastore by where each setting comes from.
func targets(ts []probe.Target, source func(string) (string, string), ca func(string) string) []string {
	setting := func(s probe.Setting) string {
		var parts []string
		if s.Env != "" {
			secret, key := source(s.Env)
			parts = append(parts, "secret "+secret+"/"+key)
		}
		if s.Value != "" {
			parts = append(parts, "value "+s.Value)
		}
		return strings.Join(parts, " or ")
	}
	var out []string
	for _, t := range ts {
		by := slices.Clone(t.By)
		sort.Strings(by)
		caFile := ""
		if t.CAFile != "" {
			caFile = ca(t.CAFile)
		}
		out = append(out, fmt.Sprintf("%s host=[%s] port=[%s] user=[%s] password=[%s] database=[%s] sslmode=[%s] login=[%s] tls=[%s] insecure=[%s] ca=[%s] skip=[%s] by=%v",
			t.Kind, setting(t.Host), setting(t.Port), setting(t.User), setting(t.Password), setting(t.Database), setting(t.SSLMode),
			setting(t.Login), setting(t.TLS), setting(t.Insecure), caFile, t.SkipLogin, by))
	}
	sort.Strings(out)
	return out
}

func podSettings(s probe.PodSpec) []string {
	out := []string{"pull " + strings.Join(s.PullSecrets, ",")}
	for _, e := range s.Env {
		if e.Name == "HTTP_PROXY" || e.Name == "HTTPS_PROXY" {
			out = append(out, e.Name+"="+e.Value)
		}
	}
	if s.CASecret != "" {
		out = append(out, "ca "+s.CASecret+"/"+s.CAKey)
	}
	out = append(out, fmt.Sprintf("nodeSelector %v", s.NodeSelector), fmt.Sprintf("tolerations %v", s.Tolerations),
		fmt.Sprintf("affinity %v", s.Affinity), fmt.Sprintf("hostAliases %v", s.HostAliases))
	sort.Strings(out)
	return out
}

func hookPodSettings(p corev1.PodSpec) []string {
	var pull []string
	for _, s := range p.ImagePullSecrets {
		pull = append(pull, s.Name)
	}
	s := probe.PodSpec{PullSecrets: pull, NodeSelector: p.NodeSelector, Tolerations: p.Tolerations, Affinity: p.Affinity, HostAliases: p.HostAliases}
	c := p.Containers[0]
	for _, e := range c.Env {
		if e.Name == "HTTP_PROXY" || e.Name == "HTTPS_PROXY" {
			s.Env = append(s.Env, e)
		}
	}
	for _, v := range p.Volumes {
		if v.Name == "ca" && v.Secret != nil {
			s.CASecret, s.CAKey = v.Secret.SecretName, v.Secret.Items[0].Key
		}
	}
	if s.CASecret != "" && !slices.Contains(c.Args, "--ca-file=/etc/ntctl/ca/ca.crt") {
		s.CASecret += " (not passed with --ca-file)"
	}
	return podSettings(s)
}

func sorted(s []string) []string {
	out := slices.Clone(s)
	sort.Strings(out)
	return out
}

func diffViews(want, got view) string {
	var b strings.Builder
	for _, part := range []struct {
		name      string
		want, got []string
	}{{"endpoints", want.addrs, got.addrs}, {"support telemetry endpoints", want.support, got.support}, {"datastores", want.datastores, got.datastores}, {"not checked", want.skipped, got.skipped}, {"pod", want.pod, got.pod}} {
		for _, w := range part.want {
			if !slices.Contains(part.got, w) {
				fmt.Fprintf(&b, "  %s, only in ntctl preflight: %s\n", part.name, w)
			}
		}
		for _, g := range part.got {
			if !slices.Contains(part.want, g) {
				fmt.Fprintf(&b, "  %s, only in the hook: %s\n", part.name, g)
			}
		}
	}
	return b.String()
}
