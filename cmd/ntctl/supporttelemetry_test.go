package main

import (
	"bytes"
	"context"
	"io"
	"reflect"
	"strings"
	"testing"

	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/NeuralTrust/ntctl/internal/chart"
	"github.com/NeuralTrust/ntctl/internal/prompt"
	"github.com/NeuralTrust/ntctl/internal/values"
)

// A JWT-shaped placeholder: three dot-separated parts, signed by nobody.
const testEnrolment = "header.payload.signature"

func supportChartFixture(withKey bool) *chart.Loaded {
	obs := map[string]any{"operationalTelemetry": false}
	if withKey {
		obs["supportTelemetry"] = map[string]any{"enabled": false, "region": ""}
	}
	return &chart.Loaded{Version: "9.9.9", Chart: &chartv2.Chart{
		Metadata: &chartv2.Metadata{Name: "neuraltrust-platform", Version: "9.9.9"},
		Values:   map[string]any{"global": map[string]any{"observability": obs}},
	}}
}

func modeValues(mode string, st map[string]any) map[string]any {
	g := map[string]any{"domain": "d.example.com"}
	if mode != "" {
		g["deploymentMode"] = mode
	}
	if st != nil {
		g["observability"] = map[string]any{"supportTelemetry": st}
	}
	return map[string]any{"global": g}
}

func supportSecretFixture() *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: values.SupportTelemetrySecret, Namespace: "neuraltrust"},
		Data: map[string][]byte{values.EnrolmentKey: []byte(testEnrolment)}}
}

func TestSettleSupportTelemetry(t *testing.T) {
	on, off := true, false
	terminal := func(input string) func(io.Writer) *prompt.Prompter {
		return func(w io.Writer) *prompt.Prompter { return prompt.Scripted(strings.NewReader(input), w) }
	}
	noTerminal := func(w io.Writer) *prompt.Prompter {
		return prompt.New(context.Background(), strings.NewReader("y\nus\n"+testEnrolment+"\n"), w, false)
	}
	st := func(kv map[string]any) map[string]any {
		return map[string]any{"global": map[string]any{"observability": map[string]any{"supportTelemetry": kv}}}
	}
	withWatchdog := func(m map[string]any) map[string]any { m["watchdog"] = map[string]any{"enabled": true}; return m }
	ours := map[string]any{"existingSecret": values.SupportTelemetrySecret}

	cases := []struct {
		name        string
		flag        *bool
		region      string
		env         string
		hint        string
		in          func(io.Writer) *prompt.Prompter
		base        map[string]any
		ask         bool
		oldChart    bool
		existing    bool
		placeholder bool
		wantVals    map[string]any
		wantToken   *string // nil: no Secret to create
		wantErr     string
		asked       string // "" means nothing may be printed as a question
	}{
		{name: "install, external, yes", in: terminal("y\nus\n" + testEnrolment + "\n"), base: modeValues("external", nil), ask: true,
			wantVals: withWatchdog(st(map[string]any{"enabled": true, "region": "us", "enrolment": ours})), wantToken: ptr(testEnrolment),
			asked: "databridge.* and telemetry.*"},
		{name: "install, saas, Enter keeps no and records it", in: terminal("\n"), base: modeValues("saas", nil), ask: true,
			wantVals: st(map[string]any{"enabled": false}), asked: "[y/N]"},
		{name: "install without a terminal never turns it on", in: noTerminal, base: modeValues("external", nil), ask: true,
			wantVals: st(map[string]any{"enabled": false})},
		{name: "install, hybrid, is not asked (operational telemetry covers it)", in: terminal(""), base: modeValues("", nil), ask: true},
		{name: "install, a chart without the key, is not asked", in: terminal(""), base: modeValues("external", nil), ask: true, oldChart: true},
		{name: "install, -f records a choice, is not asked", in: terminal(""), base: modeValues("external", map[string]any{"enabled": false}), ask: true},
		{name: "upgrade without the flag keeps on", in: terminal(""), base: modeValues("external", map[string]any{"enabled": true, "region": "eu"})},
		{name: "upgrade without the flag keeps off", in: terminal("y\n"), base: modeValues("external", map[string]any{"enabled": false})},
		{name: "flag off", flag: &off, in: terminal(""), base: modeValues("external", map[string]any{"enabled": true, "region": "eu"}),
			wantVals: st(map[string]any{"enabled": false})},
		{name: "flag on, hybrid", flag: &on, in: terminal(""), base: modeValues("hybrid", nil), wantVals: st(map[string]any{"enabled": true})},
		{name: "flag on keeps the recorded region and the existing Secret", flag: &on, in: terminal(""), existing: true,
			base:     modeValues("external", map[string]any{"enabled": false, "region": "eu"}),
			wantVals: withWatchdog(st(map[string]any{"enabled": true, "region": "eu", "enrolment": ours}))},
		{name: "flag on, token and region from the environment and flag", flag: &on, region: "US", env: testEnrolment, in: noTerminal,
			base: modeValues("saas", nil), existing: true, // the variable replaces the Secret
			wantVals: withWatchdog(st(map[string]any{"enabled": true, "region": "us", "enrolment": ours})), wantToken: ptr(testEnrolment)},
		{name: "flag on, the console's region", flag: &on, hint: "us", env: testEnrolment, in: noTerminal, base: modeValues("external", nil),
			wantVals: withWatchdog(st(map[string]any{"enabled": true, "region": "us", "enrolment": ours})), wantToken: ptr(testEnrolment)},
		{name: "flag on keeps the operator's own enrolment Secret", flag: &on, in: noTerminal,
			base:     modeValues("external", map[string]any{"region": "eu", "enrolment": map[string]any{"existingSecret": "mine"}}),
			wantVals: withWatchdog(st(map[string]any{"enabled": true, "region": "eu"}))},
		{name: "secrets-mode print leaves a placeholder", flag: &on, region: "eu", in: noTerminal, base: modeValues("external", nil), placeholder: true,
			wantVals: withWatchdog(st(map[string]any{"enabled": true, "region": "eu", "enrolment": ours})), wantToken: ptr("")},
		{name: "flag on, a chart without the key", flag: &on, in: terminal(""), base: modeValues("external", nil), oldChart: true,
			wantErr: "pick a newer chart with --version"},
		{name: "flag off, a chart without the key, only records it", flag: &off, in: terminal(""), base: modeValues("external", nil), oldChart: true,
			wantVals: st(map[string]any{"enabled": false})},
		{name: "no region without a terminal", flag: &on, env: testEnrolment, in: noTerminal, base: modeValues("external", nil),
			wantErr: "--support-telemetry-region eu or us"},
		{name: "unknown region", flag: &on, region: "ap", env: testEnrolment, in: noTerminal, base: modeValues("external", nil),
			wantErr: `must be eu or us, not "ap"`},
		{name: "no token without a terminal", flag: &on, region: "eu", in: noTerminal, base: modeValues("external", nil),
			wantErr: supportTokenEnv},
		{name: "a truncated token", flag: &on, region: "eu", env: "header.payload", in: noTerminal, base: modeValues("external", nil),
			wantErr: "2 dot-separated parts"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(supportTokenEnv, c.env)
			cs := fake.NewSimpleClientset()
			if c.existing {
				cs = fake.NewSimpleClientset(supportSecretFixture())
			}
			o := opts{support: optionalBool{v: c.flag}, supportRegion: c.region}
			o.kube.Namespace = "neuraltrust"
			var out bytes.Buffer
			p, err := o.settleSupportTelemetry(context.Background(), c.in(&out), &out, cs, supportChartFixture(!c.oldChart), c.base, c.ask, c.hint, false, c.placeholder)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want it to say %q", err, c.wantErr)
				}
				if c.env != "" && strings.Contains(err.Error(), c.env) {
					t.Errorf("the error repeats the token: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if !reflect.DeepEqual(p.vals, c.wantVals) {
				t.Errorf("values\n got  %v\n want %v", p.vals, c.wantVals)
			}
			switch {
			case c.wantToken == nil && p.secret != nil:
				t.Errorf("creates Secret %s, want none", p.secret.Name)
			case c.wantToken != nil && p.secret == nil:
				t.Error("creates no Secret")
			case c.wantToken != nil:
				if p.secret.Name != values.SupportTelemetrySecret || p.secret.Namespace != "neuraltrust" || string(p.secret.Data[values.EnrolmentKey]) != *c.wantToken {
					t.Errorf("Secret %s/%s holds %q", p.secret.Namespace, p.secret.Name, p.secret.Data[values.EnrolmentKey])
				}
			}
			if c.asked == "" && strings.Contains(out.String(), "?") {
				t.Errorf("asked when the choice was settled:\n%s", out.String())
			}
			if c.asked != "" && !strings.Contains(out.String(), c.asked) {
				t.Errorf("question does not say %q:\n%s", c.asked, out.String())
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func TestSupportTelemetryFlag(t *testing.T) {
	cases := []struct {
		args []string
		want any // nil: the values leave the choice to the chart or the release
	}{
		{nil, nil},
		{[]string{"--support-telemetry=true", "--support-telemetry-region", "EU"}, map[string]any{"enabled": true, "region": "eu"}},
		{[]string{"--support-telemetry"}, map[string]any{"enabled": true}},
		{[]string{"--support-telemetry=false", "--support-telemetry-region", "us"}, map[string]any{"enabled": false}},
	}
	for _, c := range cases {
		var o opts
		if err := parse(newFlags("upgrade", "", io.Discard, &o, true), c.args); err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		vals, err := o.effectiveValues(values.Inputs{})
		if err != nil {
			t.Fatal(err)
		}
		if got := values.Get(vals, "global", "observability", "supportTelemetry"); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: supportTelemetry = %v, want %v", c.args, got, c.want)
		}
	}
}

func TestManagedSecretsIncludeTheSupportTelemetrySecret(t *testing.T) {
	vals := values.Merge(modeValues("external", nil), values.SupportTelemetryValues(modeValues("external", nil), true, "eu"))
	if got := managedSecrets(vals)[values.SupportTelemetrySecret]; !reflect.DeepEqual(got, []string{values.EnrolmentKey}) {
		t.Errorf("managed keys of %s = %v", values.SupportTelemetrySecret, got)
	}
	own := modeValues("external", map[string]any{"enabled": true, "enrolment": map[string]any{"existingSecret": "mine"}})
	if _, ok := managedSecrets(own)[values.SupportTelemetrySecret]; ok {
		t.Error("an operator's own enrolment Secret should leave ntctl's out")
	}
}

// preflight and render only see the flag: they complete it with the values an
// install or upgrade settles, and expect the Secret it would create.
func TestSupportFlag(t *testing.T) {
	secret := map[string][]string{values.SupportTelemetrySecret: {values.EnrolmentKey}}
	settled := modeValues("saas", map[string]any{"enabled": true, "region": "eu", "enrolment": map[string]any{"existingSecret": values.SupportTelemetrySecret}})
	settled["watchdog"] = map[string]any{"enabled": true}
	cases := []struct {
		name     string
		on       *bool
		base     map[string]any
		watchdog any
		region   any
		creates  map[string][]string
	}{
		{"no flag", nil, modeValues("saas", nil), nil, nil, nil},
		{"on for a saas release", ptr(true), modeValues("saas", nil), true, "eu", secret},
		{"already settled", ptr(true), settled, nil, "eu", nil},
		{"on for a hybrid release", ptr(true), modeValues("hybrid", nil), nil, nil, nil},
		{"off", ptr(false), modeValues("saas", nil), nil, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var o opts
			o.support.v, o.supportRegion = c.on, " EU "
			vals, creates := o.supportFlag(c.base)
			if got := values.Get(vals, "watchdog", "enabled"); got != c.watchdog {
				t.Errorf("watchdog.enabled = %v, want %v", got, c.watchdog)
			}
			if got := values.Get(vals, "global", "observability", "supportTelemetry", "region"); got != c.region {
				t.Errorf("region = %v, want %v", got, c.region)
			}
			if !reflect.DeepEqual(creates, c.creates) {
				t.Errorf("creates = %v, want %v", creates, c.creates)
			}
		})
	}
}
