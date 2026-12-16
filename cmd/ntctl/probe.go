package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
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
	fs.BoolVar(&e.on, "egress-probe", true, "check from a short-lived pod in the namespace that the cluster reaches the endpoints the release dials outside it (DNS, connection, TLS, proxy)")
	fs.StringVar(&e.image, "egress-probe-image", "", "image for that pod (default: ntctl's own image for this version, from global.imageRegistry when set)")
}

// egressCheck runs the in-cluster egress probe for a release with these
// values and rendered objects, and returns its check result. It returns nil,
// having said why when it matters, when there is nothing to probe, the probe
// is off, there is no image for this build (a development build), or the
// namespace lacks what the pod needs (before install creates it).
func (e egressFlags) egressCheck(ctx context.Context, out io.Writer, cs kubernetes.Interface, ns string, vals map[string]any, objs []manifest.Object) (*preflight.Result, error) {
	addrs := manifest.Analyse(objs).Egress
	if !e.on || len(addrs) == 0 {
		return nil, nil
	}
	image := e.image
	if image == "" {
		image = probe.Image(version.Version, vals)
	}
	if image == "" {
		fmt.Fprintf(out, "Egress from inside the cluster not checked: this ntctl build (%s) has no published image; pass --egress-probe-image.\n", version.Version)
		return nil, nil
	}
	spec := probe.SpecFor(vals, image, addrs)
	if missing, err := absent(ctx, cs, ns, spec); err != nil {
		return nil, err
	} else if missing != "" {
		fmt.Fprintf(out, "Egress from inside the cluster not checked yet: %s. Install checks it once it has created what it needs.\n", missing)
		return nil, nil
	}
	fmt.Fprintf(out, "Checking egress from inside the cluster to %s…\n", strings.Join(addrs, ", "))
	rs, err := probe.Run(ctx, cs, ns, spec, egressProbeTimeout)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	r := preflight.Egress(rs, err)
	return &r, nil
}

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

// runProbe is the hidden `ntctl probe` the egress probe pod runs: it checks
// each --addr and prints one JSON report for ntctl to read from the log.
func runProbe(ctx context.Context, args []string, out io.Writer) error {
	var addrs stringList
	var caFile string
	var timeout time.Duration
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Var(&addrs, "addr", "host:port to reach (repeatable)")
	fs.StringVar(&caFile, "ca-file", "", "PEM bundle trusted next to the system roots")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "time allowed for each address")
	if err := parse(fs, args); err != nil {
		return err
	}
	if len(addrs) == 0 {
		return errors.New("probe: give at least one --addr")
	}
	rs, err := probe.CheckAll(ctx, addrs, probe.Options{CAFile: caFile, Timeout: timeout})
	if err != nil {
		return err
	}
	return probe.Encode(out, rs)
}
