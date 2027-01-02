package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"helm.sh/helm/v4/pkg/action"
	release "helm.sh/helm/v4/pkg/release/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/NeuralTrust/ntctl/internal/chart"
	"github.com/NeuralTrust/ntctl/internal/detect"
	"github.com/NeuralTrust/ntctl/internal/helm"
	"github.com/NeuralTrust/ntctl/internal/manifest"
	"github.com/NeuralTrust/ntctl/internal/preflight"
	"github.com/NeuralTrust/ntctl/internal/report"
	"github.com/NeuralTrust/ntctl/internal/secrets"
	"github.com/NeuralTrust/ntctl/internal/setup"
	"github.com/NeuralTrust/ntctl/internal/values"
	"github.com/NeuralTrust/ntctl/internal/version"
)

func runVersion(ctx context.Context, args []string, out io.Writer) error {
	var o opts
	fs := newFlags("version", "Print the ntctl version and the latest chart version.", out, &o, false)
	if err := parse(fs, args); err != nil {
		return err
	}
	fmt.Fprintf(out, "ntctl %s (commit %s, built %s)\n", version.Version, version.GitCommit, version.BuildDate)
	latest, err := chart.Latest(o.kube.Settings())
	if err != nil {
		latest = "unknown (" + err.Error() + ")"
	}
	fmt.Fprintf(out, "latest chart: %s\n", latest)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	newest, err := version.Latest(ctx, &http.Client{Timeout: 5 * time.Second}, version.ReleasesURL)
	switch {
	case err != nil:
		fmt.Fprintf(out, "latest ntctl: unknown (%v)\n", err)
	case version.Outdated(version.Version, newest):
		fmt.Fprintf(out, "latest ntctl: %s; you run %s. Update with the install script:\n  curl -sSfL https://raw.githubusercontent.com/NeuralTrust/ntctl/main/install.sh | sh\n", newest, version.Version)
	default:
		fmt.Fprintf(out, "latest ntctl: %s\n", newest)
	}
	return nil
}

func runRender(ctx context.Context, args []string, out io.Writer) error {
	var o opts
	var dir, kubeVersion string
	fs := newFlags("render", "Print the manifests an install would apply. The output matches `helm template` with the same values, for GitOps.", out, &o, true)
	fs.StringVar(&dir, "output-dir", "", "write values.yaml and manifests.yaml here instead of printing the manifests")
	fs.StringVar(&kubeVersion, "kube-version", "", "Kubernetes version to render for (default: Helm's default)")
	if err := parse(fs, args); err != nil {
		return err
	}
	vals, err := o.effectiveValues(values.Inputs{})
	if err != nil {
		return err
	}
	ch, err := chart.Load(o.kube.Settings(), chart.Source{Path: o.chartPath, Version: o.version})
	if err != nil {
		return err
	}
	if err := supportChart(ch, o.support.v); err != nil {
		return err
	}
	// The values install would write: in external and saas, the watchdog on
	// and the enrolment read from neuraltrust-support-telemetry, which the
	// operator creates.
	if support, _ := o.supportFlag(vals); support != nil {
		vals = values.Merge(vals, support)
	}
	rendered, err := helm.Render(ctx, ch, vals, helm.RenderOptions{Release: o.release, Namespace: o.kube.Namespace, KubeVersion: kubeVersion})
	if err != nil {
		return err
	}
	if dir == "" {
		_, err = io.WriteString(out, rendered)
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("creating %s: %w", dir, err)
	}
	if err := values.Save(filepath.Join(dir, "values.yaml"), vals); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "manifests.yaml"), []byte(rendered), 0o600); err != nil {
		return fmt.Errorf("writing manifests: %w", err)
	}
	fmt.Fprintf(out, "Wrote %s/values.yaml and %s/manifests.yaml (chart %s %s)\n", dir, dir, ch.Name, ch.Version)
	return nil
}

func runPreflight(ctx context.Context, args []string, out io.Writer) error {
	var o opts
	var mode, fw string
	fs := newFlags("preflight", "Check a cluster against what an install or upgrade needs. Changes nothing, apart from one short-lived pod that checks, when the namespace exists, that the cluster reaches what the release dials outside it, and reaches and logs in to its own PostgreSQL, Redis and ClickHouse (--egress-probe=false skips it).", out, &o, true)
	fs.StringVar(&mode, "for", "install", "install or upgrade")
	fs.StringVar(&o.output, "output", "text", "text or json")
	var egress egressFlags
	egress.register(fs)
	fs.StringVar(&fw, "firewall", "", "chart 4.x with TrustGuard, as for install: in-cluster or hosted (default: hosted when NT_FIREWALL_JWT is set or the Secret "+values.FirewallJWTSecret+" exists)")
	if err := parse(fs, args); err != nil {
		return err
	}
	m := preflight.Mode(mode)
	if m != preflight.ForInstall && m != preflight.ForUpgrade {
		return fmt.Errorf("--for must be install or upgrade")
	}
	if fw != "" && fw != firewallInCluster && fw != firewallHosted {
		return fmt.Errorf("--firewall must be %s or %s, not %q", firewallInCluster, firewallHosted, fw)
	}
	var willCreate map[string][]string
	if m == preflight.ForInstall {
		var err error
		if willCreate, err = o.preflightFirewall(ctx, fw); err != nil {
			return err
		}
	}
	p, err := o.prepare(ctx, m, willCreate)
	if err != nil {
		return err
	}
	// The egress probe's progress lines would break the JSON document.
	progress := out
	if o.output == "json" {
		progress = io.Discard
	}
	if rs, err := egress.egressCheck(ctx, progress, p.cs, o.kube.Namespace, p.renderValues, p.objects); err != nil {
		return err
	} else {
		p.results = append(p.results, rs...)
	}
	if err := preflight.Print(out, p.results, o.output == "json"); err != nil {
		return err
	}
	if preflight.Failed(p.results) {
		return errPreflight
	}
	return nil
}

// preflightFirewall settles TrustGuard's firewall for an install preflight the
// way install does without a terminal, so that NT_FIREWALL_JWT, an existing
// trustguard-firewall Secret or --firewall count. It returns the Secrets the
// install would create, the firewall's included, or nil to let prepare work
// them out; an install the firewall leaves open fails in prepare with how to
// settle it.
func (o *opts) preflightFirewall(ctx context.Context, choice string) (map[string][]string, error) {
	ch, err := o.loadChart()
	if err != nil {
		return nil, err
	}
	vals, err := o.effectiveValues(installDefaults(""))
	if err != nil {
		return nil, err
	}
	if !values.NeedsFirewallChoice(ch.Version, vals) {
		return nil, nil
	}
	cs, _, err := o.clients()
	if err != nil {
		return nil, err
	}
	fw, err := settleFirewall(ctx, cs, o.kube.Namespace, choice, os.Getenv("NT_FIREWALL_JWT"), false)
	if err != nil || !fw.settled {
		return nil, err
	}
	o.extra = values.Merge(orEmpty(o.extra), fw.vals)
	if vals, err = o.effectiveValues(installDefaults("")); err != nil {
		return nil, err
	}
	willCreate := managedSecrets(vals)
	if fw.secret != nil {
		willCreate[values.FirewallJWTSecret] = []string{values.FirewallJWTKey}
	}
	return willCreate, nil
}

func runStatus(ctx context.Context, args []string, out io.Writer) error {
	var o opts
	fs := newFlags("status", "Show readiness, pods that need attention and the DNS records for an install.\n\n"+
		"Exits 0 when the namespace has the release, and 4 when it has none (check --namespace and --release).", out, &o, false)
	fs.StringVar(&o.output, "output", "text", "text or json")
	if err := parse(fs, args); err != nil {
		return err
	}
	cs, dyn, err := o.clients()
	if err != nil {
		return err
	}
	cfg, err := o.kube.Helm(action.ConfigurationSetLogger(helm.Logger()))
	if err != nil {
		return err
	}
	rel, err := helm.Current(cfg, o.release)
	if err != nil {
		return err
	}
	st, err := report.Collect(ctx, cs, dyn, o.kube.Namespace)
	if err != nil {
		return err
	}
	if o.output == "json" {
		doc := map[string]any{"release": releaseSummary(rel), "status": st}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(doc); err != nil {
			return err
		}
		if rel == nil {
			return errNoRelease
		}
		return nil
	}
	if rel == nil {
		fmt.Fprintf(out, "No release %q in namespace %q.\n\n", o.release, o.kube.Namespace)
	} else {
		fmt.Fprintf(out, "Release %s: chart %s, revision %d, %s, updated %s\n",
			rel.Name, rel.Chart.Metadata.Version, rel.Version, rel.Info.Status, rel.Info.LastDeployed.Format(time.RFC3339))
		fmt.Fprintf(out, "Mode: %s\n", describeMode(values.DeploymentMode(rel.Config)))
		switch values.DeploymentMode(rel.Config) {
		case "hybrid":
			if cp, _ := values.DialedControlPlane(rel.Config); cp != "" {
				fmt.Fprintf(out, "Control plane: %s\n", cp)
			}
		case values.Dedicated:
			// A dedicated plane dials its control plane's config sync in
			// this cluster, not a control-plane domain.
			for _, ep := range values.ConfigSyncEndpoints(rel.Config) {
				fmt.Fprintf(out, "Config sync: %s\n", ep)
			}
		}
		fmt.Fprintf(out, "Operational telemetry: %s\n", values.TelemetryState(rel.Config))
		fmt.Fprintf(out, "Support telemetry: %s\n\n", values.SupportTelemetryState(rel.Config))
	}
	st.Print(out)
	// Something is not running: the next step is finding out why.
	if (rel != nil && (failed(rel) || status(rel).IsPending())) || !st.Ready() || len(st.Problems) > 0 {
		fmt.Fprintln(out, "\nRun `ntctl doctor` for the cause and how to fix it.")
	}
	if rel == nil {
		return errNoRelease
	}
	return nil
}

func releaseSummary(rel *release.Release) map[string]any {
	if rel == nil {
		return nil
	}
	telemetry, _ := values.OperationalTelemetry(rel.Config)
	support, _ := values.SupportTelemetry(rel.Config)
	return map[string]any{
		"name": rel.Name, "chart": rel.Chart.Metadata.Version, "revision": rel.Version,
		"status": rel.Info.Status.String(), "updated": rel.Info.LastDeployed,
		"deploymentMode": values.DeploymentMode(rel.Config), "operationalTelemetry": telemetry,
		"supportTelemetry": support,
	}
}

// installDefaults are what an install sets when the flags, files and answers
// leave it open: the detected platform, TrustGate and TrustGuard (dataPlane
// is opt-in), and operational telemetry off, recorded so that a later upgrade
// knows it was decided.
func installDefaults(platform string) values.Inputs {
	off := false
	return values.Inputs{Platform: platform, Products: values.DefaultProducts, OperationalTelemetry: &off}
}

// reuse layers an upgrade's values over the release's own, as Helm does with
// --reuse-values: whatever the upgrade does not set keeps its current value.
func reuse(current, vals map[string]any) map[string]any {
	return values.Merge(copyMap(current), copyMap(vals))
}

// prepared is everything an install, upgrade or preflight run works from.
type prepared struct {
	cs      kubernetes.Interface
	dyn     dynamic.Interface
	cfg     *action.Configuration
	cluster *detect.Cluster
	current *release.Release
	chart   *chart.Loaded
	// values are what ntctl passes to Helm: the full user values for an
	// install, only the changes for an upgrade.
	values  map[string]any
	results []preflight.Result
	// planned is the upgrade's server-side dry run, when the cluster allowed
	// one; objects are what the checks ran against, hooks included.
	planned *helm.Planned
	// running is what the upgrade is compared with: the current revision,
	// or after a failed one, what the cluster runs.
	running baseline
	objects []manifest.Object
	// renderValues are the values the objects were rendered with: for an
	// upgrade, the release's values with the changes on top.
	renderValues map[string]any
	// notes are changes ntctl made to the values on its own, said before the
	// operator confirms.
	notes []string
}

// prepare reads the cluster, builds the values, renders the chart and runs the
// preflight checks against what the render needs. It changes nothing.
func (o *opts) prepare(ctx context.Context, mode preflight.Mode, willCreate map[string][]string) (*prepared, error) {
	cs, dyn, err := o.clients()
	if err != nil {
		return nil, err
	}
	cluster, err := detect.Inspect(ctx, cs, dyn)
	if err != nil {
		return nil, fmt.Errorf("cannot use the cluster from your kubeconfig: %w", err)
	}
	cfg, err := o.kube.Helm(action.ConfigurationSetLogger(helm.Logger()))
	if err != nil {
		return nil, err
	}
	current, err := helm.Current(cfg, o.release)
	if err != nil {
		return nil, err
	}
	// Nothing else is worth checking for an upgrade without a release.
	if mode == preflight.ForUpgrade && current == nil {
		return nil, fmt.Errorf("no release %q in namespace %q to upgrade; use `ntctl install`, or pass --namespace/--release", o.release, o.kube.Namespace)
	}
	var defaults values.Inputs
	if mode == preflight.ForInstall {
		defaults = installDefaults(cluster.Platform)
	}
	vals, err := o.effectiveValues(defaults)
	if err != nil {
		return nil, err
	}
	ch, err := o.loadChart()
	if err != nil {
		return nil, err
	}
	if err := supportChart(ch, o.support.v); err != nil {
		return nil, err
	}
	upgrading := mode == preflight.ForUpgrade && current != nil
	base := vals
	if upgrading {
		base = reuse(current.Config, vals)
	}
	support, supportCreates := o.supportFlag(base)
	vals = values.Merge(orEmpty(vals), support)
	renderVals := vals
	var notes []string
	if upgrading {
		renderVals = reuse(current.Config, vals)
		// From chart 4.0.0 TrustGuard defaults to the hosted firewall, which
		// needs a FIREWALL_JWT this release never had: it keeps the firewall
		// it runs in the cluster instead of failing to render.
		if keep := values.KeepFirewall(ch.Version, renderVals); keep != nil {
			vals = values.Merge(orEmpty(vals), keep)
			renderVals = reuse(current.Config, vals)
			notes = append(notes, fmt.Sprintf("Chart %s defaults TrustGuard to the NeuralTrust-hosted firewall; this release keeps running the firewall in the cluster (global.firewall.deploy: true). To move to the hosted one, set trustguard.firewall.jwtExistingSecret.name to a Secret holding its FIREWALL_JWT, with global.firewall.deploy: false, in -f.", ch.Version))
		}
		// From chart 4.5.1 data-plane-api is opt-in in every mode. An external
		// or saas release that never set global.products.dataPlane runs it
		// today, and keeps it.
		if keep := values.KeepDataPlane(current.Chart.Metadata.Version, ch.Version, renderVals); keep != nil {
			vals = values.Merge(orEmpty(vals), keep)
			renderVals = reuse(current.Config, vals)
			notes = append(notes, fmt.Sprintf("Chart %s deploys data-plane-api (TrustTest red teaming) only with global.products.dataPlane: true; this release keeps running it (global.products.dataPlane: true). To remove it, run `ntctl upgrade --remove-products dataPlane`.", ch.Version))
		}
	}
	if mode == preflight.ForInstall && values.NeedsFirewallChoice(ch.Version, renderVals) {
		return nil, fmt.Errorf("chart %s sends TrustGuard to the NeuralTrust-hosted firewall, which needs this install's FIREWALL_JWT: set NT_FIREWALL_JWT (ntctl stores it in the Secret %s), or create that Secret with the key %s yourself, or run the firewall in this cluster with --firewall in-cluster (global.firewall.deploy: true)", ch.Version, values.FirewallJWTSecret, values.FirewallJWTKey)
	}
	if willCreate == nil && mode == preflight.ForInstall {
		willCreate = managedSecrets(renderVals)
	}
	if len(supportCreates) > 0 {
		all := maps.Clone(willCreate)
		if all == nil {
			all = map[string][]string{}
		}
		maps.Copy(all, supportCreates)
		willCreate = all
	}
	// An upgrade is checked against what the cluster renders in a dry run:
	// templates that look up live objects (the secrets generator's auto
	// mode, reused Secret values) then resolve as the upgrade will. A
	// client-only render is the fallback when the dry run is refused, and
	// the upgrade itself reports why.
	var planned *helm.Planned
	if mode == preflight.ForUpgrade {
		if pl, err := helm.PlanWithHooks(ctx, cfg, ch.Chart, vals, o.release, o.kube.Namespace, true); err == nil {
			planned = &pl
		}
	}
	rendered := ""
	if planned != nil {
		rendered = planned.Rendered
	} else if rendered, err = helm.Render(ctx, ch, renderVals, helm.RenderOptions{
		Release: o.release, Namespace: o.kube.Namespace, KubeVersion: cluster.Version, IsUpgrade: mode == preflight.ForUpgrade,
	}); err != nil {
		return nil, fmt.Errorf("the chart does not render with these values: %w", err)
	}
	objs, err := manifest.Parse(rendered)
	if err != nil {
		return nil, err
	}
	platform, _ := values.Get(renderVals, "global", "platform").(string)
	provider, _ := values.Get(renderVals, "global", "ingress", "provider").(string)
	nsLabels, err := detect.NamespaceLabels(ctx, cs, o.kube.Namespace)
	if err != nil {
		return nil, err
	}
	// The workloads this upgrade rolls, so capacity also counts their
	// rolling-update surge. An unreadable current manifest leaves it out.
	var rolling map[string]bool
	if mode == preflight.ForUpgrade && current != nil {
		if before, err := manifest.Parse(current.Manifest); err == nil {
			rolling = manifest.Rolled(before, objs)
		}
	}
	results, err := preflight.Run(ctx, preflight.Input{
		Mode: mode, Release: o.release, Namespace: o.kube.Namespace, ReleaseExists: current != nil,
		Cluster: cluster, Needs: manifest.Analyse(objs), Platform: platform, WillCreate: willCreate,
		IngressProvider: provider, NamespaceLabels: nsLabels, IgnoreCapacity: o.ignoreCapacity, Rolling: rolling,
		DeploymentMode: values.DeploymentMode(renderVals), Resolve: net.DefaultResolver.LookupHost,
		InlineAdminPassword: values.InlineAdminPassword(renderVals),
		DatastorePriority:   values.DatastorePriorityAvailable(ch.Defaults()),
		Secrets: func(ctx context.Context, name string) ([]string, bool, error) {
			return secrets.Keys(ctx, cs, o.kube.Namespace, name)
		},
	})
	if err != nil {
		return nil, err
	}
	return &prepared{cs: cs, dyn: dyn, cfg: cfg, cluster: cluster, current: current, chart: ch, values: vals, results: results, planned: planned, objects: objs, renderValues: renderVals, notes: notes}, nil
}

// loadChart loads the chart --chart / --version name, once per command.
func (o *opts) loadChart() (*chart.Loaded, error) {
	if o.loaded == nil {
		ch, err := chart.Load(o.kube.Settings(), chart.Source{Path: o.chartPath, Version: o.version})
		if err != nil {
			return nil, err
		}
		o.loaded = ch
	}
	return o.loaded, nil
}

// clients returns the typed and dynamic clients for the selected context.
func (o *opts) clients() (kubernetes.Interface, dynamic.Interface, error) {
	cs, err := o.kube.Clientset()
	if err != nil {
		return nil, nil, err
	}
	dyn, err := o.kube.Dynamic()
	if err != nil {
		return nil, nil, err
	}
	return cs, dyn, nil
}

// managedSecrets are the Secrets `ntctl install` creates for these values:
// the pull secret and, in hybrid, the token Secrets of the enabled products;
// in external and saas, the first admin's and the support telemetry
// enrolment token's when the values point at ntctl's. A dedicated plane takes
// no NeuralTrust token: its config sync reads the Secret its controller
// names, so only the pull secret is ntctl's.
func managedSecrets(vals map[string]any) map[string][]string {
	out := map[string][]string{secrets.PullSecret: {".dockerconfigjson"}}
	if values.DeploymentMode(vals) == values.Dedicated {
		return out
	}
	if values.DeploymentMode(vals) != "hybrid" {
		if values.Get(vals, "global", "superadmin", "existingSecret", "name") == setup.AdminSecret {
			out[setup.AdminSecret] = []string{setup.AdminEmailKey, setup.AdminPassKey}
		}
		if on, _ := values.SupportTelemetry(vals); on && values.Get(vals, "global", "observability", "supportTelemetry", "enrolment", "existingSecret") == values.SupportTelemetrySecret {
			out[values.SupportTelemetrySecret] = []string{values.EnrolmentKey}
		}
		return out
	}
	for _, s := range secrets.TokenSpecs(enabledProducts(vals)) {
		out[s.Name] = append(out[s.Name], s.Key)
	}
	return out
}

func enabledProducts(vals map[string]any) []string {
	var out []string
	for _, p := range values.Products {
		if on, _ := values.Get(vals, "global", "products", p).(bool); on {
			out = append(out, p)
		}
	}
	return out
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if mm, ok := v.(map[string]any); ok {
			out[k] = copyMap(mm)
			continue
		}
		out[k] = v
	}
	return out
}
