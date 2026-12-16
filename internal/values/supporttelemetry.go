package values

import "strings"

// SupportTelemetrySecret is the Secret ntctl stores the support telemetry
// enrolment token in, under EnrolmentKey. The chart's documentation names the
// same Secret, so an install set up by hand and one set up by ntctl match.
const SupportTelemetrySecret = "neuraltrust-support-telemetry"

// SupportTelemetryRegions are the NeuralTrust regions support telemetry can
// be sent to.
var SupportTelemetryRegions = []string{"eu", "us"}

// SupportTelemetry reads global.observability.supportTelemetry.enabled. set
// is false when the values do not record a choice, which the chart takes as
// off.
func SupportTelemetry(vals map[string]any) (on, set bool) {
	v := Get(vals, "global", "observability", "supportTelemetry", "enabled")
	on, _ = v.(bool)
	return on, v != nil
}

// SupportTelemetryAvailable reports whether a chart whose default values are
// defaults knows global.observability.supportTelemetry. Older charts ignore
// the key, so turning it on there would silently send nothing.
func SupportTelemetryAvailable(defaults map[string]any) bool {
	_, ok := Get(defaults, "global", "observability", "supportTelemetry").(map[string]any)
	return ok
}

// SupportTelemetryRegion returns the region the values send support
// telemetry to, lower-cased, or "".
func SupportTelemetryRegion(vals map[string]any) string {
	r, _ := Get(vals, "global", "observability", "supportTelemetry", "region").(string)
	return strings.ToLower(strings.TrimSpace(r))
}

// ValidRegion reports whether r is a region support telemetry can go to.
func ValidRegion(r string) bool {
	return contains(SupportTelemetryRegions, r)
}

// SupportTelemetryEnrolment reports whether the values already say where the
// watchdog finds its enrolment token: a Secret of the operator's, or a token
// the chart stores itself.
func SupportTelemetryEnrolment(vals map[string]any) bool {
	return named(vals, "global", "observability", "supportTelemetry", "enrolment", "existingSecret") ||
		named(vals, "global", "observability", "supportTelemetry", "enrolment", "token")
}

// SupportTelemetryValues returns the values that turn support telemetry on or
// off, for an install whose values are base (the release's, under the -f
// files and flags). Off only records the choice. A hybrid install sends it
// through the DataAgent it already has, so on needs nothing more there. In
// external and saas the watchdog sends it: on also sets the region, turns the
// watchdog on, and points it at SupportTelemetrySecret unless base already
// names an enrolment.
func SupportTelemetryValues(base map[string]any, on bool, region string) map[string]any {
	st := map[string]any{"enabled": on}
	out := map[string]any{"global": map[string]any{"observability": map[string]any{"supportTelemetry": st}}}
	if !on || DeploymentMode(base) == "hybrid" {
		return out
	}
	if region != "" {
		st["region"] = region
	}
	if !SupportTelemetryEnrolment(base) {
		st["enrolment"] = map[string]any{"existingSecret": SupportTelemetrySecret}
	}
	if enabled, _ := Get(base, "watchdog", "enabled").(bool); !enabled {
		out["watchdog"] = map[string]any{"enabled": true}
	}
	return out
}

// SupportTelemetryState says whether support telemetry is on and, when it is,
// where it goes. In external and saas the watchdog sends it to NeuralTrust in
// the chosen region. A hybrid install sends it with its operational telemetry,
// to the control plane it dials, which is the customer's own when it is
// attached to a central control plane. The chart ignores it for a dedicated
// plane, which runs next to its control plane.
func SupportTelemetryState(vals map[string]any) string {
	if DeploymentMode(vals) == Dedicated {
		return "not used by a dedicated data plane"
	}
	if on, _ := SupportTelemetry(vals); !on {
		return "off"
	}
	if DeploymentMode(vals) == "hybrid" {
		return "on, health metrics sent to " + telemetryDestination(vals)
	}
	region := SupportTelemetryRegion(vals)
	if region == "" {
		return "on, but no region is set (the chart refuses to render)"
	}
	return "on, health metrics sent to NeuralTrust (" + region + ", " + RegionDomain(region) + ") by the watchdog"
}

// telemetryDestination names where a hybrid install's telemetry goes: the
// control plane it dials, NeuralTrust's unless global.controlPlane.domain
// names another.
func telemetryDestination(vals map[string]any) string {
	cp, explicit := DialedControlPlane(vals)
	if !explicit || NeuralTrustDomain(cp) {
		return "NeuralTrust"
	}
	return "your control plane at " + cp
}

// clusterCollector names the OTLP collector a dedicated data plane exports to.
func clusterCollector(vals map[string]any) string {
	if ep, _ := Get(vals, "global", "clickstack", "endpoint").(string); ep != "" {
		return "the cluster's collector at " + ep
	}
	return "the cluster's collector (global.clickstack.endpoint is not set)"
}

// NeuralTrustDomain reports whether a control-plane domain is one of
// NeuralTrust's own.
func NeuralTrustDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	return d == "neuraltrust.ai" || strings.HasSuffix(d, ".neuraltrust.ai")
}
