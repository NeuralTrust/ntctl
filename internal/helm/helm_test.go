package helm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/chart/common"
	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	kubefake "helm.sh/helm/v4/pkg/kube/fake"
	rcommon "helm.sh/helm/v4/pkg/release/common"
	release "helm.sh/helm/v4/pkg/release/v1"
	"helm.sh/helm/v4/pkg/storage"
	"helm.sh/helm/v4/pkg/storage/driver"

	"github.com/NeuralTrust/ntctl/internal/chart"
)

// fakeCluster is a Helm configuration over in-memory release storage and a
// kube client whose readiness wait fails when notReady is set.
type fakeCluster struct {
	cfg  *action.Configuration
	kube *kubefake.FailingKubeClient
}

func newFakeCluster() *fakeCluster {
	k := &kubefake.FailingKubeClient{PrintingKubeClient: kubefake.PrintingKubeClient{Out: io.Discard}}
	cfg := action.NewConfiguration(action.ConfigurationSetLogger(slog.DiscardHandler))
	cfg.Releases = storage.Init(driver.NewMemory())
	cfg.KubeClient = k
	cfg.Capabilities = common.DefaultCapabilities
	return &fakeCluster{cfg: cfg, kube: k}
}

func (f *fakeCluster) notReady(on bool) {
	f.kube.WaitError = nil
	if on {
		f.kube.WaitError = context.DeadlineExceeded
	}
}

func tinyChart() *chart.Loaded {
	ch := &chartv2.Chart{
		Metadata: &chartv2.Metadata{APIVersion: "v2", Name: "tiny", Version: "1.0.0"},
		Templates: []*common.File{{Name: "templates/cm.yaml", Data: []byte(
			"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: tiny\ndata:\n  v: {{ .Values.v | default \"0\" | quote }}\n")}},
	}
	return &chart.Loaded{Chart: ch, Name: "tiny", Version: "1.0.0"}
}

func TestUpgradeRollsBackToTheLastWorkingRevision(t *testing.T) {
	ctx := context.Background()
	f := newFakeCluster()
	if _, err := Install(ctx, f.cfg, tinyChart(), map[string]any{"v": "1"}, "rel", "ns", time.Minute, nil); err != nil {
		t.Fatalf("install: %v", err)
	}
	f.notReady(true)
	res, err := Upgrade(ctx, f.cfg, tinyChart(), map[string]any{"v": "2"}, "rel", "ns", time.Minute, false)
	if !errors.Is(err, ErrNotReady) {
		t.Fatalf("err = %v, want ErrNotReady", err)
	}
	if res.RolledBackTo != 1 {
		t.Fatalf("RolledBackTo = %d, want 1", res.RolledBackTo)
	}
	// The fake cluster is never ready, so the restored revision is not either.
	if res.RollbackReady {
		t.Error("RollbackReady = true on a cluster that never becomes ready")
	}
	hist, _ := history(f.cfg, "rel")
	if last := hist[len(hist)-1]; last.Config["v"] != "1" {
		t.Fatalf("the rollback revision should carry revision 1's values, got %v", last.Config)
	}
}

func TestUpgradeWithNothingToRollBackTo(t *testing.T) {
	ctx := context.Background()
	f := newFakeCluster()
	f.notReady(true)
	if _, err := Install(ctx, f.cfg, tinyChart(), nil, "rel", "ns", time.Minute, nil); !errors.Is(err, ErrNotReady) {
		t.Fatalf("install err = %v, want ErrNotReady", err)
	}
	res, err := Upgrade(ctx, f.cfg, tinyChart(), nil, "rel", "ns", time.Minute, false)
	if err == nil {
		t.Fatal("upgrade of a never-ready release should fail while it stays unready")
	}
	if res.RolledBackTo != 0 {
		t.Fatalf("RolledBackTo = %d, want 0: there was no working revision", res.RolledBackTo)
	}
}

// TestUpgradeRollbackSeenPastMaxHistory: once history is pruned to
// MaxHistory, its length no longer grows, and a rollback must still be seen.
func TestUpgradeRollbackSeenPastMaxHistory(t *testing.T) {
	ctx := context.Background()
	f := newFakeCluster()
	if _, err := Install(ctx, f.cfg, tinyChart(), map[string]any{"v": "0"}, "rel", "ns", time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 12; i++ {
		if _, err := Upgrade(ctx, f.cfg, tinyChart(), map[string]any{"v": fmt.Sprint(i)}, "rel", "ns", time.Minute, false); err != nil {
			t.Fatalf("upgrade %d: %v", i, err)
		}
	}
	f.notReady(true)
	res, err := Upgrade(ctx, f.cfg, tinyChart(), map[string]any{"v": "bad"}, "rel", "ns", time.Minute, false)
	if !errors.Is(err, ErrNotReady) {
		t.Fatalf("err = %v, want ErrNotReady", err)
	}
	if res.RolledBackTo != 13 {
		t.Fatalf("RolledBackTo = %d, want 13 (the last working revision)", res.RolledBackTo)
	}
}

func TestUninstallRemovesTheReleaseAndItsHistory(t *testing.T) {
	ctx := context.Background()
	f := newFakeCluster()
	f.notReady(true)
	// A release that never became ready uninstalls like any other.
	if _, err := Install(ctx, f.cfg, tinyChart(), nil, "rel", "ns", time.Minute, nil); !errors.Is(err, ErrNotReady) {
		t.Fatalf("install err = %v", err)
	}
	f.notReady(false)
	if err := Uninstall(f.cfg, "rel", time.Minute); err != nil {
		t.Fatal(err)
	}
	if cur, err := Current(f.cfg, "rel"); err != nil || cur != nil {
		t.Fatalf("after uninstall: %v, %v; want no release", cur, err)
	}
	if _, err := Install(ctx, f.cfg, tinyChart(), nil, "rel", "ns", time.Minute, nil); err != nil {
		t.Fatalf("the name should be free again: %v", err)
	}
}

func TestLastWorking(t *testing.T) {
	rev := func(v int, st rcommon.Status) *release.Release {
		return &release.Release{Version: v, Info: &release.Info{Status: st}}
	}
	if got := LastWorking([]*release.Release{rev(1, rcommon.StatusFailed)}); got != nil {
		t.Fatalf("a failed-only history has no working revision, got %d", got.Version)
	}
	hist := []*release.Release{rev(1, rcommon.StatusSuperseded), rev(2, rcommon.StatusDeployed), rev(3, rcommon.StatusFailed)}
	if got := LastWorking(hist); got == nil || got.Version != 2 {
		t.Fatalf("LastWorking = %v, want revision 2", got)
	}
}

func TestUpgradeKeepsValues(t *testing.T) {
	ctx := context.Background()
	f := newFakeCluster()
	if _, err := Install(ctx, f.cfg, tinyChart(), map[string]any{"v": "1", "keep": "me"}, "rel", "ns", time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Upgrade(ctx, f.cfg, tinyChart(), map[string]any{"v": "2"}, "rel", "ns", time.Minute, false); err != nil {
		t.Fatal(err)
	}
	cur, _ := Current(f.cfg, "rel")
	if cur.Config["keep"] != "me" || cur.Config["v"] != "2" {
		t.Fatalf("values after upgrade = %v, want keep=me and v=2", cur.Config)
	}
}

func TestRollbackRestoresAnEarlierRevision(t *testing.T) {
	ctx := context.Background()
	f := newFakeCluster()
	if _, err := Install(ctx, f.cfg, tinyChart(), map[string]any{"v": "1"}, "rel", "ns", time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Upgrade(ctx, f.cfg, tinyChart(), map[string]any{"v": "2"}, "rel", "ns", time.Minute, false); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(f.cfg, "rel", 1, time.Minute); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	cur, _ := Current(f.cfg, "rel")
	if cur.Version != 3 || cur.Config["v"] != "1" {
		t.Fatalf("after rollback: revision %d values %v, want revision 3 with revision 1's values", cur.Version, cur.Config)
	}
	hist, err := History(f.cfg, "rel")
	if err != nil || len(hist) != 3 {
		t.Fatalf("history = %d revisions, %v", len(hist), err)
	}
}

// TestInstallStoppedEarlyIsFailedNotPending: stopping the wait must leave a
// release Helm can upgrade again, never one locked in pending-install.
func TestInstallStoppedEarlyIsFailedNotPending(t *testing.T) {
	ctx := context.Background()
	f := newFakeCluster()
	f.notReady(true)
	stop, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Install(ctx, f.cfg, tinyChart(), nil, "rel", "ns", time.Minute, stop); !errors.Is(err, ErrStopped) {
		t.Fatalf("err = %v, want ErrStopped", err)
	}
	cur, err := Current(f.cfg, "rel")
	if err != nil || cur == nil || cur.Info.Status != rcommon.StatusFailed {
		t.Fatalf("after a stopped install: %v, %v; want a failed release", cur, err)
	}
}

// taggedChart renders one Deployment whose image tag defaults to tag, as the
// platform chart's values.yaml sets each component's default.
func taggedChart(version, tag string) *chart.Loaded {
	ch := &chartv2.Chart{
		Metadata: &chartv2.Metadata{APIVersion: "v2", Name: "tagged", Version: version},
		Values:   map[string]any{"image": map[string]any{"tag": tag}},
		Templates: []*common.File{{Name: "templates/deploy.yaml", Data: []byte(
			"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  template:\n    spec:\n      containers:\n      - name: app\n        image: \"app:{{ .Values.image.tag }}\"\n")}},
	}
	return &chart.Loaded{Chart: ch, Name: "tagged", Version: version}
}

func TestUpgradeTakesTheNewChartsDefaults(t *testing.T) {
	for _, tc := range []struct {
		name string
		vals map[string]any
		want string
	}{
		{"default tag moves", map[string]any{"other": "x"}, "app:2"},
		{"pinned tag stays", map[string]any{"image": map[string]any{"tag": "pinned"}}, "app:pinned"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFakeCluster()
			if _, err := Install(ctx, f.cfg, taggedChart("1.0.0", "1"), tc.vals, "rel", "ns", time.Minute, nil); err != nil {
				t.Fatal(err)
			}
			planned, err := Plan(ctx, f.cfg, taggedChart("2.0.0", "2").Chart, nil, "rel", "ns", true)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(planned, tc.want) {
				t.Fatalf("plan renders %q, want %s", planned, tc.want)
			}
			if _, err := Upgrade(ctx, f.cfg, taggedChart("2.0.0", "2"), nil, "rel", "ns", time.Minute, false); err != nil {
				t.Fatal(err)
			}
			cur, _ := Current(f.cfg, "rel")
			if !strings.Contains(cur.Manifest, tc.want) {
				t.Fatalf("upgrade applied %q, want %s", cur.Manifest, tc.want)
			}
		})
	}
}
