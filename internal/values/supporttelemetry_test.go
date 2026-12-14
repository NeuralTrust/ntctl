package values

import (
	"reflect"
	"testing"
)

func vals(kv map[string]any) map[string]any { return map[string]any{"global": kv} }

func TestSupportTelemetryValues(t *testing.T) {
	external := vals(map[string]any{"deploymentMode": "external"})
	st := func(m map[string]any) map[string]any {
		return map[string]any{"observability": map[string]any{"supportTelemetry": m}}
	}
	cases := []struct {
		name   string
		base   map[string]any
		on     bool
		region string
		want   map[string]any
	}{
		{"off only records the choice", external, false, "eu", map[string]any{"global": st(map[string]any{"enabled": false})}},
		{"hybrid needs nothing more", vals(map[string]any{}), true, "eu", map[string]any{"global": st(map[string]any{"enabled": true})}},
		{"external: region, ntctl's Secret, watchdog on", external, true, "us", map[string]any{
			"global":   st(map[string]any{"enabled": true, "region": "us", "enrolment": map[string]any{"existingSecret": SupportTelemetrySecret}}),
			"watchdog": map[string]any{"enabled": true},
		}},
		{"saas keeps the operator's Secret and running watchdog", map[string]any{
			"global":   map[string]any{"deploymentMode": "saas", "observability": map[string]any{"supportTelemetry": map[string]any{"enrolment": map[string]any{"existingSecret": "mine"}}}},
			"watchdog": map[string]any{"enabled": true},
		}, true, "eu", map[string]any{"global": st(map[string]any{"enabled": true, "region": "eu"})}},
		{"an inline token is an enrolment too", vals(map[string]any{"deploymentMode": "external", "observability": map[string]any{"supportTelemetry": map[string]any{"enrolment": map[string]any{"token": "a.b.c"}}}}),
			true, "", map[string]any{"global": st(map[string]any{"enabled": true}), "watchdog": map[string]any{"enabled": true}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := SupportTelemetryValues(c.base, c.on, c.region); !reflect.DeepEqual(got, c.want) {
				t.Errorf("got  %v\nwant %v", got, c.want)
			}
		})
	}
}

func TestSupportTelemetryAvailable(t *testing.T) {
	if SupportTelemetryAvailable(vals(map[string]any{"observability": map[string]any{"operationalTelemetry": false}})) {
		t.Error("a chart without the key reported support telemetry")
	}
	if !SupportTelemetryAvailable(vals(map[string]any{"observability": map[string]any{"supportTelemetry": map[string]any{"enabled": false}}})) {
		t.Error("a chart with the key did not report support telemetry")
	}
}

func TestSupportTelemetryState(t *testing.T) {
	on := func(kv map[string]any) map[string]any {
		g := map[string]any{"observability": map[string]any{"supportTelemetry": map[string]any{"enabled": true, "region": kv["region"]}}}
		for k, v := range kv {
			if k != "region" {
				g[k] = v
			}
		}
		return vals(g)
	}
	cases := []struct {
		name string
		vals map[string]any
		want string
	}{
		{"unset", vals(map[string]any{}), "off"},
		{"external eu", on(map[string]any{"deploymentMode": "external", "region": "eu"}), "on, health metrics sent to NeuralTrust (eu, neuraltrust.ai) by the watchdog"},
		{"saas us", on(map[string]any{"deploymentMode": "saas", "region": "US"}), "on, health metrics sent to NeuralTrust (us, us.neuraltrust.ai) by the watchdog"},
		{"external without a region", on(map[string]any{"deploymentMode": "external"}), "on, but no region is set (the chart refuses to render)"},
		{"hybrid on NeuralTrust", on(map[string]any{"saasRegion": "us"}), "on, health metrics sent to NeuralTrust"},
		{"hybrid attached to a central control plane", on(map[string]any{"controlPlane": map[string]any{"domain": "cp.example.com"}}), "on, health metrics sent to your control plane at cp.example.com"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := SupportTelemetryState(c.vals); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestTelemetryStateFollowsTheDialedControlPlane(t *testing.T) {
	op := func(extra map[string]any) map[string]any {
		g := map[string]any{"observability": map[string]any{"operationalTelemetry": true}}
		for k, v := range extra {
			g[k] = v
		}
		return vals(g)
	}
	cases := []struct {
		name string
		vals map[string]any
		want string
	}{
		{"central control plane", op(map[string]any{"controlPlane": map[string]any{"domain": "cp.example.com"}}), "on, sent to your control plane at cp.example.com"},
		{"explicit NeuralTrust domain", op(map[string]any{"controlPlane": map[string]any{"domain": "us.neuraltrust.ai"}}), "on, sent to NeuralTrust"},
		{"saas mode is not hybrid", op(map[string]any{"deploymentMode": "saas", "controlPlane": map[string]any{"domain": "cp.example.com"}}), "on, sent to your in-cluster collector"},
		{"support telemetry turns it on in hybrid", vals(map[string]any{"observability": map[string]any{"supportTelemetry": map[string]any{"enabled": true}}}), "on, sent to NeuralTrust"},
		{"support telemetry does not in external", vals(map[string]any{"deploymentMode": "external", "observability": map[string]any{"supportTelemetry": map[string]any{"enabled": true}}}), "off"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := TelemetryState(c.vals); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestNeuralTrustDomain(t *testing.T) {
	for d, want := range map[string]bool{
		"neuraltrust.ai": true, "us.neuraltrust.ai": true, "Dev.NeuralTrust.ai.": true,
		"cp.example.com": false, "neuraltrust.ai.example.com": false, "notneuraltrust.ai": false,
	} {
		if got := NeuralTrustDomain(d); got != want {
			t.Errorf("NeuralTrustDomain(%q) = %v, want %v", d, got, want)
		}
	}
}
