package preflight

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/NeuralTrust/ntctl/internal/detect"
	"github.com/NeuralTrust/ntctl/internal/manifest"
)

var nvidia = map[string]string{"accelerator": "nvidia"}

func gnode(name string, gpus int64) detect.Node {
	n := cnode(name, 8000, 30*gi, nvidia, gpuTaint)
	n.GPU = gpus
	return n
}

// workers is n GPU worker pods of one GPU each, on the GPU pool.
func workers(n int64) manifest.PodGroup {
	return manifest.PodGroup{NodeSelector: nvidia, Tolerations: []corev1.Toleration{gpuTol},
		Workloads: []string{"Deployment/w"}, CPUMilli: n * 1000, Memory: n * 4 * gi, GPU: n,
		Pods: []manifest.Pod{{Workload: "Deployment/w", CPUMilli: 1000, Memory: 4 * gi, GPU: 1}}}
}

func TestGPUSkippedWithoutGPUWorkloads(t *testing.T) {
	in := capIn([]detect.Node{cnode("w1", 8000, 30*gi, nil), gnode("g1", 0)}, general(4000, 10*gi))
	if _, ok := gpu(in); ok {
		t.Fatal("a release with no GPU workload gets no GPU result")
	}
	if rs, err := Run(t.Context(), in); err != nil || has(checks(rs), "gpu") {
		t.Fatalf("Run should not report gpu: %v %v", checks(rs), err)
	}
}

func TestGPUFailsWhenTheDevicePluginIsMissing(t *testing.T) {
	// The GPU pool matches the workers' selector and taint, so capacity
	// passes, but no node advertises nvidia.com/gpu.
	in := capIn([]detect.Node{cnode("w1", 8000, 30*gi, nil), gnode("g1", 0), gnode("g2", 0)}, general(4000, 10*gi), workers(4))
	if r := capacity(in); r.Severity != OK {
		t.Fatalf("capacity should pass: %s %s", r.Severity, r.Message)
	}
	r, ok := gpu(in)
	if !ok || r.Severity != Fail || !strings.Contains(r.Message, "none of the 2 nodes they can run on advertises nvidia.com/gpu") {
		t.Fatalf("got %v %s: %s", ok, r.Severity, r.Message)
	}
	if r.Code != "NT-PF-012" || !strings.Contains(r.Fix, "device plugin") {
		t.Errorf("code %s, fix %q", r.Code, r.Fix)
	}
}

func TestGPUCountsSharedSlots(t *testing.T) {
	// Two L4 nodes with four MPS clients each advertise eight slots.
	nodes := []detect.Node{gnode("g1", 4), gnode("g2", 4)}
	r, _ := gpu(capIn(nodes, workers(8)))
	if r.Severity != OK || !strings.Contains(strings.Join(r.Detail, "\n"), "needs 8 GPU slots, 8 of 8 free") {
		t.Fatalf("eight workers on eight slots should fit: %s %s %v", r.Severity, r.Message, r.Detail)
	}
	r, _ = gpu(capIn(nodes, workers(10)))
	if r.Severity != Fail || !strings.Contains(r.Message, "need 10 GPU slots and 8 of 8 are free") {
		t.Fatalf("ten workers on eight slots should fail: %s %s", r.Severity, r.Message)
	}
	if !strings.Contains(r.Fix, "MPS") {
		t.Errorf("fix should name MPS sharing: %q", r.Fix)
	}
}

func TestGPUSubtractsOtherNamespacesOnly(t *testing.T) {
	g1, g2 := gnode("g1", 4), gnode("g2", 4)
	g1.Used["other"] = detect.Usage{GPU: 3}
	// The release's own running workers keep their slots on an upgrade.
	g2.Used["neuraltrust"] = detect.Usage{GPU: 4}
	r, _ := gpu(capIn([]detect.Node{g1, g2}, workers(5)))
	if r.Severity != OK || !strings.Contains(strings.Join(r.Detail, "\n"), "5 of 8 free") {
		t.Fatalf("got %s %s %v", r.Severity, r.Message, r.Detail)
	}
	r, _ = gpu(capIn([]detect.Node{g1, g2}, workers(6)))
	if r.Severity != Fail {
		t.Fatalf("six workers on five free slots should fail: %s %s", r.Severity, r.Message)
	}
}

func TestGPUShortfallOnlyWarnsWhenNodesCanBeAdded(t *testing.T) {
	in := capIn([]detect.Node{gnode("g1", 2)}, workers(4))
	in.Cluster.Autoscaling = true
	if r, _ := gpu(in); r.Severity != Warn || !strings.Contains(r.Message, "autoscaler") {
		t.Fatalf("autoscaling: %s %s", r.Severity, r.Message)
	}
	in.Cluster.Autoscaling, in.IgnoreCapacity = false, true
	if r, _ := gpu(in); r.Severity != Warn || !strings.Contains(r.Message, "--ignore-capacity") {
		t.Fatalf("--ignore-capacity: %s %s", r.Severity, r.Message)
	}
	// Neither makes a pool without the device plugin pass.
	in = capIn([]detect.Node{gnode("g1", 0)}, workers(1))
	in.Cluster.Autoscaling, in.IgnoreCapacity = true, true
	if r, _ := gpu(in); r.Severity != Fail {
		t.Fatalf("no nvidia.com/gpu: %s %s", r.Severity, r.Message)
	}
}

func TestGPUPodLargerThanAnyNode(t *testing.T) {
	w := workers(2)
	w.Pods[0].GPU = 2
	r, _ := gpu(capIn([]detect.Node{gnode("g1", 1), gnode("g2", 1)}, w))
	if r.Severity != Fail || !strings.Contains(r.Message, "more than any of its nodes offers (at most 1)") {
		t.Fatalf("got %s %s", r.Severity, r.Message)
	}
}

func TestGPULeavesUnplaceableGroupsToCapacity(t *testing.T) {
	// No node matches the GPU workers at all: capacity fails with its own
	// message, and the GPU check does not report a second failure.
	in := capIn([]detect.Node{cnode("w1", 8000, 30*gi, nil)}, workers(2))
	r, ok := gpu(in)
	if !ok || r.Severity != OK || !strings.Contains(r.Message, "see the capacity check") {
		t.Fatalf("got %v %s %s", ok, r.Severity, r.Message)
	}
}

func checks(rs []Result) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Check)
	}
	return out
}
