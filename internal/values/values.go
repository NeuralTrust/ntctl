// Package values builds the chart values ntctl installs with: a few generated
// keys from flags, with the operator's own values files layered on top.
package values

import (
	"fmt"
	"os"

	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/cli/values"
	"helm.sh/helm/v4/pkg/getter"
	"sigs.k8s.io/yaml"

	"github.com/NeuralTrust/ntctl/internal/gatewayapi"
)

// Products the chart knows, in the order they are reported.
var Products = []string{"trustgate", "trustguard", "dataPlane"}

// Secret names and keys the chart reads for the per-product tokens. They match
// values-required.yaml in the chart repo.
const (
	TrustGateConfigSync  = "agentgateway-config-sync"
	TrustGuardConfigSync = "trustguard-config-sync"
	TrustGateEnrolment   = "dataagent-enrolment-trustgate"
	TrustGuardEnrolment  = "dataagent-enrolment-trustguard"
	ConfigSyncKey        = "CONFIG_SYNC_TOKEN"
	EnrolmentKey         = "ENROLMENT_TOKEN"
)

// Modes are the deployment modes the chart knows, the default first.
var Modes = []string{"hybrid", "external", "saas"}

// Inputs are the convenience flags. Empty fields generate nothing, so a render
// driven only by -f files matches `helm template` with the same files.
type Inputs struct {
	// Mode is global.deploymentMode. Only a hybrid data plane reads the
	// console's tokens, so the token Secret references are generated for
	// hybrid (or an unset mode) only.
	Mode string
	// ControlPlane is global.controlPlane.domain: the control plane a
	// hybrid data plane dials, when it is not NeuralTrust's for the region.
	ControlPlane string
	Domain       string
	Platform     string
	Products     []string
	// Gateway, when set, exposes the endpoints as HTTPRoutes on that Gateway
	// instead of Ingresses.
	Gateway *gatewayapi.ParentRef
	// OperationalTelemetry, when set, turns the gateway's and TrustGuard's own
	// traces and metrics on or off.
	OperationalTelemetry *bool
}

// Generate returns the values the flags stand for.
func Generate(in Inputs) map[string]any {
	global := map[string]any{}
	if in.Mode != "" {
		global["deploymentMode"] = in.Mode
	}
	if in.Domain != "" {
		global["domain"] = in.Domain
	}
	if in.ControlPlane != "" {
		global["controlPlane"] = map[string]any{"domain": in.ControlPlane}
	}
	if in.Platform != "" {
		global["platform"] = in.Platform
	}
	if g := in.Gateway; g != nil {
		ref := map[string]any{"name": g.Name, "namespace": g.Namespace}
		if g.SectionName != "" {
			ref["sectionName"] = g.SectionName
		}
		global["ingress"] = map[string]any{
			"provider":   "gateway-api",
			"gatewayApi": map[string]any{"parentRefs": []any{ref}},
		}
	}
	if in.OperationalTelemetry != nil {
		global["observability"] = map[string]any{"operationalTelemetry": *in.OperationalTelemetry}
	}
	out := SetProducts(in.Products)
	if len(global) > 0 {
		out = Merge(out, map[string]any{"global": global})
	}
	return Merge(out, TokenRefs(out, in.Products))
}

// SetProducts turns on the products named and the others off, and nothing
// else; it is empty for no products.
func SetProducts(products []string) map[string]any {
	if len(products) == 0 {
		return map[string]any{}
	}
	enabled := map[string]any{}
	for _, p := range Products {
		enabled[p] = contains(products, p)
	}
	return map[string]any{"global": map[string]any{"products": enabled}}
}

// TokenRefs returns the references that make each of products read its tokens
// from the Secrets ntctl creates. It leaves out what vals already settle: a
// Secret of their own, a token written inline, or config sync turned off. It
// is empty outside hybrid, the only mode that dials with tokens.
func TokenRefs(vals map[string]any, products []string) map[string]any {
	out := map[string]any{}
	if DeploymentMode(vals) != "hybrid" {
		return out
	}
	for _, p := range products {
		var root, configSync, enrolment string
		switch p {
		case "trustgate":
			root, configSync, enrolment = "agentgateway", TrustGateConfigSync, TrustGateEnrolment
		case "trustguard":
			root, configSync, enrolment = "trustguard", TrustGuardConfigSync, TrustGuardEnrolment
		default:
			continue
		}
		refs := map[string]any{}
		on, set := Get(vals, root, "configSync", "enabled").(bool)
		if (on || !set) && !hasToken(vals, root, "configSync") {
			refs["configSync"] = secretRef(configSync)
		}
		if !hasToken(vals, root, "dataagent", "enrolment") {
			refs["dataagent"] = map[string]any{"enrolment": secretRef(enrolment)}
		}
		if len(refs) > 0 {
			out[root] = refs
		}
	}
	return out
}

// hasToken reports whether the block at path names a Secret or holds a token.
func hasToken(vals map[string]any, path ...string) bool {
	block, _ := Get(vals, path...).(map[string]any)
	return named(block, "existingSecret", "name") || named(block, "token")
}

func secretRef(name string) map[string]any {
	return map[string]any{"existingSecret": map[string]any{"name": name}}
}

// ProductDelta returns the values that turn the products in add on and those
// in remove off, leaving every other product as it is: what an upgrade applies
// over the release's own values. In hybrid an added TrustGate or TrustGuard
// reads ntctl's token Secrets, unless current already names Secrets of its
// own; other modes need no token.
func ProductDelta(current map[string]any, add, remove []string) map[string]any {
	out := map[string]any{}
	if len(add) == 0 && len(remove) == 0 {
		return out
	}
	products := map[string]any{}
	for _, p := range add {
		products[p] = true
	}
	for _, p := range remove {
		products[p] = false
	}
	out["global"] = map[string]any{"products": products}
	return Merge(out, TokenRefs(current, add))
}

func named(vals map[string]any, path ...string) bool {
	s, _ := Get(vals, path...).(string)
	return s != ""
}

// Files reads values files in order, later files winning, as helm -f does.
func Files(settings *cli.EnvSettings, files []string) (map[string]any, error) {
	opts := &values.Options{ValueFiles: files}
	vals, err := opts.MergeValues(getter.All(settings))
	if err != nil {
		return nil, fmt.Errorf("reading values files: %w", err)
	}
	return vals, nil
}

// Merge deep-merges override onto base and returns base.
func Merge(base, override map[string]any) map[string]any {
	for k, v := range override {
		if vm, ok := v.(map[string]any); ok {
			if bm, ok := base[k].(map[string]any); ok {
				base[k] = Merge(bm, vm)
				continue
			}
		}
		base[k] = v
	}
	return base
}

// Get returns the value at a dotted path, or nil.
func Get(vals map[string]any, path ...string) any {
	var cur any = vals
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[p]
	}
	return cur
}

// DeploymentMode returns global.deploymentMode, or the chart's default,
// hybrid.
func DeploymentMode(vals map[string]any) string {
	if m, _ := Get(vals, "global", "deploymentMode").(string); m != "" {
		return m
	}
	return "hybrid"
}

// Dedicated is the chart's mode for one product's data plane, deployed by a
// controller into a cluster that already runs that product's control plane.
// ntctl does not install it, but reads it: status, doctor and support-bundle.
const Dedicated = "dedicated"

// DialsControlPlane reports whether these values deploy a data plane that
// dials a control plane running elsewhere: hybrid (NeuralTrust's, or a
// central one) or dedicated (the control plane of the cluster it runs in).
// The chart treats both alike for products (opt-in) and config sync.
func DialsControlPlane(vals map[string]any) bool {
	return IsDataPlaneMode(DeploymentMode(vals))
}

// IsDataPlaneMode is DialsControlPlane for a mode already read.
func IsDataPlaneMode(mode string) bool {
	return mode == "hybrid" || mode == Dedicated
}

// ConfigSyncEndpoints lists the config-sync endpoints a dedicated data plane's
// products dial, as "<product> <endpoint>", for the products it deploys that
// set one.
func ConfigSyncEndpoints(vals map[string]any) []string {
	var out []string
	for _, p := range Installed(vals) {
		root := p
		switch p {
		case "trustgate":
			root = "agentgateway"
		case "trustguard":
		default:
			continue
		}
		if ep, _ := Get(vals, root, "configSync", "endpoint").(string); ep != "" {
			out = append(out, p+" "+ep)
		}
	}
	return out
}

// ConsoleHost returns the host the chart serves the control-plane app on, as
// its ingress helper picks it: the component's host, else <hostPrefix>.<domain>.
func ConsoleHost(vals map[string]any) string {
	app := []string{"control-plane-app", "controlPlane", "components", "app"}
	if h, _ := Get(vals, append(app, "host")...).(string); h != "" {
		return h
	}
	prefix, _ := Get(vals, append(app, "hostPrefix")...).(string)
	if prefix == "" {
		prefix = "app"
	}
	domain, _ := Get(vals, "global", "domain").(string)
	return prefix + "." + domain
}

// InlineAdminPassword reports whether the values set the console admin's
// password directly (global.superadmin.password) instead of through a Secret.
func InlineAdminPassword(vals map[string]any) bool {
	v := Get(vals, "global", "superadmin", "password")
	return v != nil && fmt.Sprint(v) != ""
}

// Installed lists the products the chart deploys for these values, by the
// chart's own rule: dataPlane, and any product in hybrid and dedicated, is on
// only when its flag is true; trustgate and trustguard in external and saas
// are on unless their flag is false; dedicated never deploys dataPlane.
// Charts before 4.5.1 also deployed an unset dataPlane in external and saas;
// KeepDataPlane pins it on when such a release upgrades.
func Installed(vals map[string]any) []string {
	optIn := DialsControlPlane(vals)
	dedicated := DeploymentMode(vals) == Dedicated
	var out []string
	for _, p := range Products {
		if dedicated && p == "dataPlane" {
			continue
		}
		on, set := Get(vals, "global", "products", p).(bool)
		if ((optIn || p == "dataPlane") && on) || (!optIn && p != "dataPlane" && (on || !set)) {
			out = append(out, p)
		}
	}
	return out
}

// OperationalTelemetry reads global.observability.operationalTelemetry. set is
// false when the values do not record a choice, which the chart takes as off.
func OperationalTelemetry(vals map[string]any) (on, set bool) {
	v := Get(vals, "global", "observability", "operationalTelemetry")
	on, _ = v.(bool)
	return on, v != nil
}

// TelemetryState says whether operational telemetry is on and, when it is,
// where it goes. A hybrid install sends it to the control plane it dials:
// NeuralTrust's, or the customer's own when global.controlPlane.domain points
// at a central control plane. In hybrid, support telemetry turns it on too, as
// the chart does. A dedicated plane sends it to its cluster's collector,
// global.clickstack.endpoint. Other modes send it to the install's in-cluster
// collector.
func TelemetryState(vals map[string]any) string {
	on, _ := OperationalTelemetry(vals)
	mode := DeploymentMode(vals)
	hybrid := mode == "hybrid"
	if support, _ := SupportTelemetry(vals); hybrid && support {
		on = true
	}
	switch {
	case !on:
		return "off"
	case hybrid:
		return "on, sent to " + telemetryDestination(vals)
	case mode == Dedicated:
		return "on, sent to " + clusterCollector(vals)
	default:
		return "on, sent to your in-cluster collector"
	}
}

// Save writes the values the operator would pass to helm. They hold no
// credentials: tokens live only in Kubernetes Secrets.
func Save(path string, vals map[string]any) error {
	b, err := yaml.Marshal(vals)
	if err != nil {
		return fmt.Errorf("encoding values: %w", err)
	}
	header := []byte("# Values for neuraltrust-platform, written by ntctl. No credentials are stored here.\n" +
		"# Use with: helm upgrade --install neuraltrust-platform <chart> -f " + path + "\n")
	if err := os.WriteFile(path, append(header, b...), 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
