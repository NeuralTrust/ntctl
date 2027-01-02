package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/NeuralTrust/ntctl/internal/helm"
	"github.com/NeuralTrust/ntctl/internal/manifest"
	"github.com/NeuralTrust/ntctl/internal/preflight"
	"github.com/NeuralTrust/ntctl/internal/probe"
	"github.com/NeuralTrust/ntctl/internal/version"
)

// egressProbeTimeout bounds the probe pod, image pull included.
const egressProbeTimeout = 3 * time.Minute

// egressFlags are --egress-probe and --egress-probe-image.
type egressFlags struct {
	on    bool
	image string
}

func (e *egressFlags) register(fs *flag.FlagSet) {
	fs.BoolVar(&e.on, "egress-probe", true, "check from a short-lived pod in the namespace that the cluster reaches the endpoints the release dials outside it (DNS, connection, TLS, proxy), and reaches and logs in to its own PostgreSQL, Redis and ClickHouse")
	fs.StringVar(&e.image, "egress-probe-image", "", "image for that pod (default: ntctl's own image for this version, from global.imageRegistry when set)")
}

// egressCheck runs the in-cluster probe for a release with these values and
// rendered objects: the endpoints it dials outside the cluster (NT-PF-013)
// and the PostgreSQL, Redis and ClickHouse it connects to that it does not run itself
// (NT-PF-014), from one pod. When the registry refuses to give the cluster the
// pod's image, it says so (NT-PF-016). It returns a result for each it checked, none,
// having said why when it matters, when there is nothing to probe, the probe
// is off, there is no image for this build (a development build), or the
// namespace lacks what the pod needs (before install creates it).
func (e egressFlags) egressCheck(ctx context.Context, out io.Writer, cs kubernetes.Interface, ns string, vals map[string]any, objs []manifest.Object) ([]preflight.Result, error) {
	if !e.on {
		return nil, nil
	}
	needs := manifest.Analyse(objs)
	addrs := slices.Concat(needs.Egress, needs.EmailEgress())
	sec := secretLookup(ctx, cs, ns)
	ds := manifest.Datastores(objs, sec.keys)
	if len(addrs) == 0 && len(ds) == 0 {
		return nil, nil
	}
	image := e.image
	if image == "" {
		image = probe.Image(version.Version, vals)
	}
	if image == "" {
		fmt.Fprintf(out, "Egress and datastores from inside the cluster not checked: this ntctl build (%s) has no published image; pass --egress-probe-image.\n", version.Version)
		return nil, nil
	}
	spec := probe.SpecFor(vals, image, addrs)
	skipped := spec.AddDatastores(ds, sec.exists)
	if missing, err := absent(ctx, cs, ns, spec); err != nil {
		return nil, err
	} else if missing != "" {
		fmt.Fprintf(out, "Egress and datastores from inside the cluster not checked yet: %s. Install checks them once it has created what it needs.\n", missing)
		return nil, nil
	}
	var rs []probe.Result
	var runErr error
	if len(spec.Addrs) > 0 || len(spec.Datastores) > 0 {
		fmt.Fprintf(out, "Checking from inside the cluster: %s…\n", checked(spec.Addrs, ds))
		rs, runErr = probe.Run(ctx, cs, ns, spec, egressProbeTimeout)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	var endpoints, stores []probe.Result
	for _, r := range rs {
		if r.Kind == "" {
			endpoints = append(endpoints, r)
		} else {
			stores = append(stores, r)
		}
	}
	var results []preflight.Result
	// An image given with --egress-probe-image may come from a registry the
	// platform does not use.
	if e.image == "" {
		if r, refused := preflight.Registry(spec, runErr); refused {
			results = append(results, r)
			runErr = probe.ErrPullDenied
		}
	}
	if len(spec.Addrs) > 0 {
		results = append(results, preflight.Egress(endpoints, needs.SupportEgress, needs.EmailEgress(), runErr))
	}
	if len(spec.Datastores) > 0 || len(skipped) > 0 {
		err := runErr
		if len(spec.Datastores) == 0 {
			err = nil
		}
		results = append(results, preflight.Datastores(stores, skipped, err))
	}
	return results, nil
}

// checked names what egressCheck checks: the endpoints and each datastore once.
func checked(addrs []string, ds []manifest.Datastore) string {
	var what []string
	if len(addrs) > 0 {
		what = append(what, "egress to "+strings.Join(addrs, ", "))
	}
	for _, d := range ds {
		if !slices.Contains(what, d.Name()) {
			what = append(what, d.Name())
		}
	}
	return strings.Join(what, "; ")
}

// printUnchecked says what a dry run leaves out: the in-cluster check needs a
// pod, and a dry run creates nothing. The install or upgrade itself runs it
// and stops when it fails, so a clean dry run alone does not promise that the
// real run goes through. next says when it is checked.
func (e egressFlags) printUnchecked(ctx context.Context, out io.Writer, cs kubernetes.Interface, ns string, objs []manifest.Object, next string) {
	if !e.on {
		return
	}
	needs := manifest.Analyse(objs)
	what := checked(slices.Concat(needs.Egress, needs.EmailEgress()), manifest.Datastores(objs, secretLookup(ctx, cs, ns).keys))
	if what == "" {
		return
	}
	fmt.Fprintf(out, "Not checked, because it takes a short-lived pod in the namespace: %s. %s\n", what, next)
}

// secretIndex answers, for the datastore check, which Secrets are in the
// namespace and which keys they hold. Values are never kept.
type secretIndex struct {
	ctx   context.Context
	cs    kubernetes.Interface
	ns    string
	cache map[string]*secretKeys
}

type secretKeys struct {
	exists bool
	keys   []string
}

func secretLookup(ctx context.Context, cs kubernetes.Interface, ns string) *secretIndex {
	return &secretIndex{ctx: ctx, cs: cs, ns: ns, cache: map[string]*secretKeys{}}
}

func (s *secretIndex) get(name string) *secretKeys {
	if k, ok := s.cache[name]; ok {
		return k
	}
	k := &secretKeys{}
	sec, err := s.cs.CoreV1().Secrets(s.ns).Get(s.ctx, name, metav1.GetOptions{})
	switch {
	case err == nil:
		k.exists = true
		for key := range sec.Data {
			k.keys = append(k.keys, key)
		}
		sort.Strings(k.keys)
	case apierrors.IsForbidden(err):
		// Not allowed to read it: assume it is there, keys unknown. The
		// pod reads it through its own references.
		k.exists = true
	}
	s.cache[name] = k
	return k
}

func (s *secretIndex) exists(name string) bool   { return s.get(name).exists }
func (s *secretIndex) keys(name string) []string { return s.get(name).keys }

// absent names what the probe pod needs that the namespace does not have:
// the namespace itself, a pull Secret or the CA Secret; "" when it has all.
func absent(ctx context.Context, cs kubernetes.Interface, ns string, spec probe.PodSpec) (string, error) {
	if _, err := cs.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		return fmt.Sprintf("namespace %s does not exist", ns), nil
	} else if err != nil && !apierrors.IsForbidden(err) {
		return "", err
	}
	names := append([]string{}, spec.PullSecrets...)
	if spec.CASecret != "" {
		names = append(names, spec.CASecret)
	}
	for _, name := range names {
		if _, err := cs.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
			return fmt.Sprintf("the Secret %s is not in namespace %s", name, ns), nil
		} else if err != nil && !apierrors.IsForbidden(err) {
			return "", err
		}
	}
	return "", nil
}

// renderedObjects renders the chart with these values, for a check that
// needs what the release will dial once its values are final.
func (o *opts) renderedObjects(ctx context.Context, p *prepared) ([]manifest.Object, error) {
	rendered, err := helm.Render(ctx, p.chart, p.values, helm.RenderOptions{Release: o.release, Namespace: o.kube.Namespace, KubeVersion: p.cluster.Version})
	if err != nil {
		return nil, fmt.Errorf("the chart does not render with these values: %w", err)
	}
	return manifest.Parse(rendered)
}

// runProbe is the hidden `ntctl probe`. The probe pod runs it with each
// --addr and each datastore in --datastores, and it prints one JSON report for
// ntctl to read from the log. The chart's preflight hook runs it with
// --release, the release's workloads as the chart renders them, and
// --report text: it plans the same checks as `ntctl preflight`, prints them as
// preflight does, and fails when one does, which stops the install or upgrade.
func runProbe(ctx context.Context, args []string, out io.Writer) error {
	var addrs stringList
	var caFile, datastores, release, secretsDir, report string
	var timeout time.Duration
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Var(&addrs, "addr", "host:port to reach over TLS, or a mail server as smtp://host:port or smtps://host:port (repeatable)")
	fs.StringVar(&datastores, "datastores", "", "JSON list of the datastores to log in to; passwords are read from the environment")
	fs.StringVar(&release, "release", "", "the release's rendered workloads and the ConfigMaps and Secrets they read, as a file or env:<VAR>; plans the checks from them")
	fs.StringVar(&secretsDir, "secrets-dir", probe.SecretsDir, "with --release: where the Secret keys the workloads read are mounted, as <dir>/<secret>/<key>")
	fs.StringVar(&report, "report", "json", "json (for ntctl to read) or text (for a person, and a failing exit code when a check fails)")
	fs.StringVar(&caFile, "ca-file", "", "PEM bundle trusted next to the system roots")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "time allowed for each address")
	if err := parse(fs, args); err != nil {
		return err
	}
	if report != "json" && report != "text" {
		return fmt.Errorf("probe: --report must be json or text, not %q", report)
	}
	var ts []probe.Target
	if datastores != "" {
		if err := json.Unmarshal([]byte(datastores), &ts); err != nil {
			return fmt.Errorf("probe: --datastores: %w", err)
		}
	}
	o := probe.Options{CAFile: caFile, Timeout: timeout}
	var skipped, support []string
	if release != "" {
		text, err := readRelease(release)
		if err != nil {
			return fmt.Errorf("probe: --release: %w", err)
		}
		objs, err := manifest.Parse(text)
		if err != nil {
			return fmt.Errorf("probe: --release: %w", err)
		}
		plan, err := probe.FromRelease(objs, secretsDir)
		if err != nil {
			return fmt.Errorf("probe: %w", err)
		}
		addrs = append(addrs, plan.Addrs...)
		ts = append(ts, plan.Datastores...)
		skipped = plan.Skipped
		support = plan.SupportAddrs
		o.Getenv = plan.Getenv
	}
	if len(addrs) == 0 && len(ts) == 0 && release == "" {
		return errors.New("probe: give at least one --addr, --datastores or --release")
	}
	var rs []probe.Result
	if len(addrs) > 0 {
		r, err := probe.CheckAll(ctx, addrs, o)
		if err != nil {
			return err
		}
		rs = append(rs, r...)
	}
	if len(ts) > 0 {
		r, err := probe.CheckDatastores(ctx, ts, o)
		if err != nil {
			return err
		}
		rs = append(rs, r...)
	}
	if report == "json" {
		return probe.Encode(out, rs)
	}
	return printProbe(out, rs, support, len(addrs) > 0, len(ts) > 0 || len(skipped) > 0, skipped)
}

// readRelease reads --release: a file, or env:<VAR> for the variable the
// chart's preflight hook passes the workloads in.
func readRelease(src string) (string, error) {
	if name, ok := strings.CutPrefix(src, "env:"); ok {
		v, set := os.LookupEnv(name)
		if !set {
			return "", fmt.Errorf("%s is not set", name)
		}
		return v, nil
	}
	b, err := os.ReadFile(src) // #nosec G304 -- path chosen by the operator
	return string(b), err
}

// printProbe prints the probe's results as `ntctl preflight` prints them, and
// returns errPreflight when one failed.
func printProbe(out io.Writer, rs []probe.Result, support []string, egress, datastores bool, skipped []string) error {
	var endpoints, stores []probe.Result
	for _, r := range rs {
		if r.Kind == "" {
			endpoints = append(endpoints, r)
		} else {
			stores = append(stores, r)
		}
	}
	var results []preflight.Result
	if egress {
		results = append(results, preflight.Egress(endpoints, support, nil, nil))
	}
	if datastores {
		results = append(results, preflight.Datastores(stores, skipped, nil))
	}
	if len(results) == 0 {
		_, err := fmt.Fprintln(out, "Nothing to check: the release dials nothing outside the cluster and runs its own datastores.")
		return err
	}
	if err := preflight.Print(out, results, false); err != nil {
		return err
	}
	if preflight.Failed(results) {
		fmt.Fprintln(out, "\nStopped before anything changed. Fix the above and run the install or upgrade again, or set global.preflight.enabled=false to skip this check.")
		return errPreflight
	}
	return nil
}
