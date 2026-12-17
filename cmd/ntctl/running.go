package main

import (
	"fmt"

	release "helm.sh/helm/v4/pkg/release/v1"

	"github.com/NeuralTrust/ntctl/internal/diff"
	"github.com/NeuralTrust/ntctl/internal/helm"
	"github.com/NeuralTrust/ntctl/internal/manifest"
)

// baseline is what an upgrade or a rollback from a revision changes: the
// objects to compare the target with, and the chart they came from.
type baseline struct {
	objects []manifest.Object
	chart   string
	// note explains, for a failed revision, what the objects are.
	note string
}

// running returns the baseline for leaving cur. That is cur's manifest,
// unless cur failed: its manifest may never have been applied, as when
// another tool's apply was refused, so the objects come from the cluster,
// each as the last working revision left it or as cur applied it (see
// diff.Running). Comparing with the failed manifest would hide every change
// it never made.
func running(cur *release.Release, hist []*release.Release, live diff.Lookup) (baseline, error) {
	objs, err := manifest.Parse(cur.Manifest)
	if err != nil {
		return baseline{}, fmt.Errorf("reading the deployed manifest: %w", err)
	}
	b := baseline{objects: objs, chart: cur.Chart.Metadata.Version}
	if !failed(cur) {
		return b, nil
	}
	var before []*release.Release
	for _, r := range hist {
		if r.Version < cur.Version {
			before = append(before, r)
		}
	}
	working := helm.LastWorking(before)
	if working == nil {
		b.objects = diff.Running(objs, nil, live)
		b.note = fmt.Sprintf("Revision %d (chart %s) failed and no earlier revision worked, so what changes is shown against the part of it the cluster holds.", cur.Version, cur.Chart.Metadata.Version)
		return b, nil
	}
	w, err := manifest.Parse(working.Manifest)
	if err != nil {
		return baseline{}, fmt.Errorf("reading revision %d: %w", working.Version, err)
	}
	b.objects = diff.Running(objs, w, live)
	b.chart = working.Chart.Metadata.Version
	b.note = fmt.Sprintf("Revision %d (chart %s) failed, so its manifest may not be what runs. What changes is shown against the cluster:\n"+
		"each resource as revision %d (chart %s, the last that worked) left it, or as revision %d applied it.",
		cur.Version, cur.Chart.Metadata.Version, working.Version, working.Chart.Metadata.Version, cur.Version)
	return b, nil
}
