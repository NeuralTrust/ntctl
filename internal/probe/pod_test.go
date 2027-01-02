package probe

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func spec() PodSpec {
	return PodSpec{
		Image:        "registry.example/nt-docker/ntctl:v1.0.0",
		PullSecrets:  []string{"gcr-secret"},
		Env:          []corev1.EnvVar{{Name: "HTTPS_PROXY", Value: "http://proxy:3128"}},
		NodeSelector: map[string]string{"pool": "nt"},
		HostAliases:  []corev1.HostAlias{{IP: "10.0.0.5", Hostnames: []string{"config-sync.example.test"}}},
		CASecret:     "control-plane-ca",
		Addrs:        []string{"config-sync.example.test:443", "telemetry.example.test:443"},
	}
}

func TestPodFor(t *testing.T) {
	p := podFor(spec(), time.Minute)
	c := p.Spec.Containers[0]
	args := strings.Join(c.Args, " ")
	for _, want := range []string{"probe", "--addr config-sync.example.test:443", "--addr telemetry.example.test:443", "--ca-file " + caMount + "/ca.crt"} {
		if !strings.Contains(args, want) {
			t.Errorf("args %q miss %q", args, want)
		}
	}
	if *p.Spec.AutomountServiceAccountToken || *p.Spec.ActiveDeadlineSeconds != 60 || p.Spec.RestartPolicy != corev1.RestartPolicyNever {
		t.Errorf("pod spec: %+v", p.Spec)
	}
	sc := c.SecurityContext
	if !*sc.RunAsNonRoot || *sc.AllowPrivilegeEscalation || !*sc.ReadOnlyRootFilesystem || sc.Capabilities.Drop[0] != "ALL" {
		t.Errorf("security context: %+v", sc)
	}
	if p.Spec.ImagePullSecrets[0].Name != "gcr-secret" || p.Spec.NodeSelector["pool"] != "nt" || len(p.Spec.HostAliases) != 1 {
		t.Errorf("scheduling or pull: %+v", p.Spec)
	}
	if v := p.Spec.Volumes[0].Secret; v.SecretName != "control-plane-ca" || v.Items[0].Key != "ca.crt" {
		t.Errorf("CA volume: %+v", v)
	}

	s := spec()
	s.CASecret = ""
	if p := podFor(s, time.Minute); len(p.Spec.Volumes) != 0 || strings.Contains(strings.Join(p.Spec.Containers[0].Args, " "), "--ca-file") {
		t.Errorf("no CA secret still mounts one: %+v", p.Spec)
	}
}

// fakeCluster creates pods with a name and moves them to the given state on
// the first Get.
func fakeCluster(t *testing.T, status corev1.PodStatus) *fake.Clientset {
	t.Helper()
	cs := fake.NewClientset()
	cs.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		p := a.(k8stesting.CreateAction).GetObject().(*corev1.Pod)
		p.Name = p.GenerateName + "abcde"
		p.Status = status
		return false, p, nil
	})
	return cs
}

func TestRunPullFailure(t *testing.T) {
	cs := fakeCluster(t, corev1.PodStatus{Phase: corev1.PodPending, ContainerStatuses: []corev1.ContainerStatus{{
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "not found"}},
	}}})
	_, err := Run(context.Background(), cs, "nt", spec(), 10*time.Second)
	if !errors.Is(err, ErrNoImage) {
		t.Fatalf("got %v", err)
	}
	assertDeleted(t, cs)
}

// The messages are what containerd, CRI-O and the registries return.
func TestRunPullFailureKind(t *testing.T) {
	for _, c := range []struct {
		name, reason, message string
		want                  error
	}{
		{"artifact registry, revoked key", "ErrImagePull", `failed to pull and unpack image "r/ntctl:v1.0.0": failed to resolve reference "r/ntctl:v1.0.0": failed to authorize: failed to fetch oauth token: unexpected status from GET request to https://r/v2/token: 401 Unauthorized`, ErrPullDenied},
		{"artifact registry, no grant", "ErrImagePull", `failed to authorize: failed to fetch anonymous token: unexpected status: 403 Forbidden`, ErrPullDenied},
		{"ecr, no credentials", "ErrImagePull", `pull access denied, repository does not exist or may require authorization: authorization failed: no basic auth credentials`, ErrPullDenied},
		{"cri-o", "ErrImagePull", `reading manifest v1.0.0 in r/ntctl: unauthorized: authentication required`, ErrPullDenied},
		{"back-off that repeats the cause", "ImagePullBackOff", `Back-off pulling image "r/ntctl:v1.0.0": ErrImagePull: denied: Permission "artifactregistry.repositories.downloadArtifacts" denied on resource`, ErrPullDenied},
		{"tag not mirrored", "ErrImagePull", `failed to resolve reference "r/ntctl:v1.0.0": r/ntctl:v1.0.0: not found`, ErrImageMissing},
		{"cri-o, tag not mirrored", "ErrImagePull", `reading manifest v1.0.0 in r/ntctl: manifest unknown`, ErrImageMissing},
		{"no route to the registry", "ErrImagePull", `dial tcp 192.0.2.1:443: i/o timeout`, nil},
		{"dns", "ErrImagePull", `dial tcp: lookup r.example.com on 192.0.2.53:53: no such host`, nil},
		{"back-off without a cause", "ImagePullBackOff", `Back-off pulling image "r/denied/ntctl:v1.0.0"`, nil},
		{"invalid name", "InvalidImageName", `couldn't parse image name`, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			cs := fakeCluster(t, corev1.PodStatus{Phase: corev1.PodPending, ContainerStatuses: []corev1.ContainerStatus{{
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: c.reason, Message: c.message}},
			}}})
			_, err := Run(context.Background(), cs, "nt", spec(), 10*time.Second)
			if !errors.Is(err, ErrNoImage) || !strings.Contains(err.Error(), c.message) {
				t.Fatalf("got %v", err)
			}
			for _, kind := range []error{ErrPullDenied, ErrImageMissing} {
				if got := errors.Is(err, kind); got != (kind == c.want) {
					t.Errorf("errors.Is(%q) = %v", kind, got)
				}
			}
		})
	}
}

func TestRunNeverScheduled(t *testing.T) {
	cs := fakeCluster(t, corev1.PodStatus{Phase: corev1.PodPending, Conditions: []corev1.PodCondition{{
		Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Message: "0/3 nodes are available",
	}}})
	_, err := Run(context.Background(), cs, "nt", spec(), 1500*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "0/3 nodes are available") {
		t.Fatalf("got %v", err)
	}
	assertDeleted(t, cs)
}

func TestRunSucceeded(t *testing.T) {
	// The fake clientset's log stream is the fixed text "fake logs", so a
	// finished pod is read as one without a report.
	cs := fakeCluster(t, corev1.PodStatus{Phase: corev1.PodSucceeded})
	_, err := Run(context.Background(), cs, "nt", spec(), 10*time.Second)
	if err == nil || !strings.Contains(err.Error(), "no report") {
		t.Fatalf("got %v", err)
	}
	assertDeleted(t, cs)
}

func assertDeleted(t *testing.T, cs *fake.Clientset) {
	t.Helper()
	pods, err := cs.CoreV1().Pods("nt").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pods.Items) != 0 {
		t.Fatalf("the probe pod was left behind: %s", pods.Items[0].Name)
	}
}
