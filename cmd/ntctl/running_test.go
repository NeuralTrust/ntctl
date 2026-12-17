package main

import (
	"bytes"
	"strings"
	"testing"

	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	rcommon "helm.sh/helm/v4/pkg/release/common"
	release "helm.sh/helm/v4/pkg/release/v1"

	"github.com/NeuralTrust/ntctl/internal/diff"
	"github.com/NeuralTrust/ntctl/internal/manifest"
)

func revision(v int, st rcommon.Status, chartVersion, image string) *release.Release {
	return &release.Release{
		Version: v, Info: &release.Info{Status: st},
		Chart:    &chartv2.Chart{Metadata: &chartv2.Metadata{Name: "neuraltrust-platform", Version: chartVersion}},
		Manifest: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: proxy\nspec:\n  template:\n    spec:\n      containers:\n      - name: proxy\n        image: " + image + "\n",
	}
}

// After a revision the cluster refused (the helm CLI conflicting with
// ntctl's fields), the preview starts from what runs, not from the failed
// manifest, and says so (AUT-1177).
func TestRunningAfterAFailedRevision(t *testing.T) {
	good := revision(1, rcommon.StatusDeployed, "3.6.6", "registry.example.com/proxy:1.0.0")
	bad := revision(2, rcommon.StatusFailed, "3.7.0", "registry.example.com/proxy:2.0.0")
	liveObjs, _ := manifest.Parse(good.Manifest)
	lookup := func(manifest.Object) (manifest.Object, bool) { return liveObjs[0], true }

	b, err := running(bad, []*release.Release{good, bad}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if b.chart != "3.6.6" || !strings.Contains(b.note, "Revision 2 (chart 3.7.0) failed") || !strings.Contains(b.note, "revision 1 (chart 3.6.6, the last that worked)") {
		t.Fatalf("baseline = %+v", b)
	}
	res, err := compareObjects(b.objects, bad.Manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Components()) != 1 || res.Components()[0].String() != "proxy 1.0.0 → 2.0.0" {
		t.Fatalf("an upgrade to 3.7.0 still moves the image: %+v", res)
	}

	// A revision that worked is its own baseline, and the cluster is not read.
	b, err = running(good, []*release.Release{good}, func(manifest.Object) (manifest.Object, bool) {
		t.Fatal("read the cluster for a working revision")
		return nil, false
	})
	if err != nil || b.chart != "3.6.6" || b.note != "" || len(b.objects) != 1 {
		t.Fatalf("baseline = %+v, %v", b, err)
	}
}

// A successful upgrade lists what Helm kept but no longer manages, with the
// command that deletes it (AUT-1205).
func TestPrintKept(t *testing.T) {
	var out bytes.Buffer
	printKept(&out, "neuraltrust", diff.Result{})
	if out.Len() != 0 {
		t.Fatalf("nothing kept: %q", out.String())
	}
	printKept(&out, "neuraltrust", diff.Result{Changes: []diff.Change{
		{Kind: "PersistentVolumeClaim", Name: "data-postgresql-0", Op: diff.Removed, Kept: true},
		{Kind: "Secret", Name: "gone", Op: diff.Removed},
		{Kind: "Deployment", Name: "proxy", Op: diff.Changed},
	}})
	got := out.String()
	if !strings.Contains(got, "kubectl delete persistentvolumeclaim data-postgresql-0 --namespace neuraltrust") || strings.Contains(got, "gone") || strings.Contains(got, "proxy") {
		t.Fatalf("kept:\n%s", got)
	}
}
