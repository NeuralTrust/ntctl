package values

import (
	"reflect"
	"strings"
	"testing"
)

// dedicatedValues is shaped like the values the controller that creates
// dedicated planes sends: one product, config sync in the cluster, credentials
// in the platform Secret, the generator off.
func dedicatedValues(product string) map[string]any {
	root := map[string]string{"trustgate": "agentgateway", "trustguard": "trustguard"}[product]
	return map[string]any{
		"global": map[string]any{
			"deploymentMode": "dedicated",
			"saasRegion":     "eu",
			"products":       map[string]any{"trustgate": product == "trustgate", "trustguard": product == "trustguard"},
			"platformSecret": map[string]any{"existingSecret": map[string]any{"name": "plane-1-credentials"}},
			"clickstack":     map[string]any{"endpoint": "http://otel-collector.observability.svc.cluster.local:4318"},
			"secrets":        map[string]any{"generator": map[string]any{"enabled": false}},
		},
		root: map[string]any{
			"configSync": map[string]any{
				"endpoint":       product + "-control-plane.control.svc.cluster.local:50051",
				"existingSecret": map[string]any{"name": "plane-1-credentials"},
			},
		},
	}
}

func TestDialsControlPlane(t *testing.T) {
	for mode, want := range map[string]bool{"": true, "hybrid": true, "dedicated": true, "external": false, "saas": false} {
		vals := map[string]any{"global": map[string]any{"deploymentMode": mode}}
		if got := DialsControlPlane(vals); got != want {
			t.Errorf("mode %q: DialsControlPlane = %v, want %v", mode, got, want)
		}
		if got := IsDataPlaneMode(DeploymentMode(vals)); got != want {
			t.Errorf("mode %q: IsDataPlaneMode = %v, want %v", mode, got, want)
		}
	}
}

func TestDedicatedReadsAsADataPlane(t *testing.T) {
	gate := dedicatedValues("trustgate")
	if got := Installed(gate); !reflect.DeepEqual(got, []string{"trustgate"}) {
		t.Errorf("Installed = %v, want only trustgate: products are opt-in, as in hybrid", got)
	}
	// The chart never deploys data-plane-api in dedicated, whatever the flag.
	withDP := dedicatedValues("trustguard")
	Get(withDP, "global", "products").(map[string]any)["dataPlane"] = true
	if got := Installed(withDP); !reflect.DeepEqual(got, []string{"trustguard"}) {
		t.Errorf("Installed = %v, want only trustguard", got)
	}
	if keep := KeepDataPlane("4.4.0", "4.6.0", gate); keep != nil {
		t.Errorf("KeepDataPlane = %v, want nil: a dedicated plane never ran data-plane-api", keep)
	}
	want := []string{"trustgate trustgate-control-plane.control.svc.cluster.local:50051"}
	if got := ConfigSyncEndpoints(gate); !reflect.DeepEqual(got, want) {
		t.Errorf("ConfigSyncEndpoints = %v, want %v", got, want)
	}
	if got := ConfigSyncEndpoints(map[string]any{}); got != nil {
		t.Errorf("ConfigSyncEndpoints of hybrid defaults = %v, want none", got)
	}
}

func TestDedicatedTelemetry(t *testing.T) {
	v := dedicatedValues("trustguard")
	if got := TelemetryState(v); got != "off" {
		t.Errorf("TelemetryState = %q, want off", got)
	}
	// Support telemetry does not turn operational telemetry on, as it does in
	// hybrid: the chart ignores it for a dedicated plane.
	Get(v, "global").(map[string]any)["observability"] = map[string]any{"supportTelemetry": map[string]any{"enabled": true}}
	if got := TelemetryState(v); got != "off" {
		t.Errorf("TelemetryState with support telemetry = %q, want off", got)
	}
	if got := SupportTelemetryState(v); got != "not used by a dedicated data plane" {
		t.Errorf("SupportTelemetryState = %q", got)
	}
	Get(v, "global", "observability").(map[string]any)["operationalTelemetry"] = true
	if got := TelemetryState(v); !strings.Contains(got, "the cluster's collector at http://otel-collector.observability") {
		t.Errorf("TelemetryState = %q, want the cluster's collector", got)
	}
}
