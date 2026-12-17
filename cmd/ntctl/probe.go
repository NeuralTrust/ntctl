package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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
// (NT-PF-014), from one pod. It returns a result for each it checked, none,
// having said why when it matters, when there is nothing to probe, the probe
// is off, there is no image for this build (a development build), or the
// namespace lacks what the pod needs (before install creates it).
func (e egressFlags) egressCheck(ctx context.Context, out io.Writer, cs kubernetes.Interface, ns string, vals map[string]any, objs []manifest.Object) ([]preflight.Result, error) {
	if !e.on {
		return nil, nil
	}
	addrs := manifest.Analyse(objs).Egress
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
		var what []string
		if len(spec.Addrs) > 0 {
			what = append(what, "egress to "+strings.Join(spec.Addrs, ", "))
		}
		for _, d := range ds {
			if !slices.Contains(what, d.Name()) {
				what = append(what, d.Name())
			}
		}
		fmt.Fprintf(out, "Checking from inside the cluster: %s…\n", strings.Join(what, "; "))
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
	if len(spec.Addrs) > 0 {
		results = append(results, preflight.Egress(endpoints, runErr))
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

// runProbe is the hidden `ntctl probe` the probe pod runs: it checks each
// --addr and each datastore in --datastores, and prints one JSON report for
// ntctl to read from the log.
func runProbe(ctx context.Context, args []string, out io.Writer) error {
	var addrs stringList
	var caFile, datastores string
	var timeout time.Duration
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Var(&addrs, "addr", "host:port to reach (repeatable)")
	fs.StringVar(&datastores, "datastores", "", "JSON list of the datastores to log in to; passwords are read from the environment")
	fs.StringVar(&caFile, "ca-file", "", "PEM bundle trusted next to the system roots")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "time allowed for each address")
	if err := parse(fs, args); err != nil {
		return err
	}
	var ts []probe.Target
	if datastores != "" {
		if err := json.Unmarshal([]byte(datastores), &ts); err != nil {
			return fmt.Errorf("probe: --datastores: %w", err)
		}
	}
	if len(addrs) == 0 && len(ts) == 0 {
		return errors.New("probe: give at least one --addr or --datastores")
	}
	o := probe.Options{CAFile: caFile, Timeout: timeout}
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
	return probe.Encode(out, rs)
}
