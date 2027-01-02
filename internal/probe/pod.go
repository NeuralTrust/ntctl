package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Component labels the probe pods, so they can be found and cleaned up.
const Component = "egress-probe"

// caMount is where the pod finds the control-plane CA bundle.
const caMount = "/etc/ntctl/ca"

// PodSpec is what the probe pod needs from the release's values: its image,
// how to pull it, where it may run, and the proxy and CA the workloads use.
type PodSpec struct {
	Image       string
	PullSecrets []string
	// Env carries the proxy variables, exactly as the chart sets them.
	Env          []corev1.EnvVar
	NodeSelector map[string]string
	Tolerations  []corev1.Toleration
	Affinity     *corev1.Affinity
	HostAliases  []corev1.HostAlias
	// CASecret and CAKey name the control-plane CA bundle, when there is one.
	CASecret, CAKey string
	Addrs           []string
	// Datastores are logged in to as the workloads do (see AddDatastores),
	// with the Secret volumes their CA bundles need.
	Datastores []Target
	Volumes    []corev1.Volume
	Mounts     []corev1.VolumeMount
}

// ErrNoImage means the probe image could not be pulled, so nothing was
// checked.
var ErrNoImage = errors.New("the probe image could not be pulled")

// The two causes of ErrNoImage that a pull failure's message tells apart.
var (
	// ErrPullDenied means the registry refused the credentials the pod pulls
	// with. Some registries answer the same when the image is not there.
	ErrPullDenied = fmt.Errorf("%w: the registry refused the cluster's credentials", ErrNoImage)
	// ErrImageMissing means the registry has no such image.
	ErrImageMissing = fmt.Errorf("%w: the registry does not have it", ErrNoImage)
)

// Run creates the probe pod in ns, waits for it to finish within timeout,
// reads its report and deletes it, whatever happened.
func Run(ctx context.Context, cs kubernetes.Interface, ns string, spec PodSpec, timeout time.Duration) ([]Result, error) {
	pod, err := cs.CoreV1().Pods(ns).Create(ctx, podFor(spec, timeout), metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("creating the probe pod: %w", err)
	}
	defer func() {
		// The caller's context may be done: cleanup gets its own.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		zero := int64(0)
		_ = cs.CoreV1().Pods(ns).Delete(dctx, pod.Name, metav1.DeleteOptions{GracePeriodSeconds: &zero})
	}()
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		p, err := cs.CoreV1().Pods(ns).Get(wctx, pod.Name, metav1.GetOptions{})
		if err != nil {
			if wctx.Err() != nil {
				return nil, notFinished(pod.Name, p, timeout)
			}
			return nil, fmt.Errorf("reading the probe pod: %w", err)
		}
		if why, bad := pullFailure(p); bad {
			return nil, fmt.Errorf("%w: %s: %s", pullError(why), spec.Image, why)
		}
		if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			raw, err := cs.CoreV1().Pods(ns).GetLogs(pod.Name, &corev1.PodLogOptions{Container: "probe"}).DoRaw(ctx)
			if err != nil {
				return nil, fmt.Errorf("reading the probe's log: %w", err)
			}
			rs, err := Decode(string(raw))
			if err != nil {
				return nil, fmt.Errorf("%w (pod %s ended %s): %s", err, pod.Name, p.Status.Phase, lastLine(string(raw)))
			}
			return rs, nil
		}
		select {
		case <-wctx.Done():
			return nil, notFinished(pod.Name, p, timeout)
		case <-time.After(time.Second):
		}
	}
}

// notFinished says why the pod did not finish: most often it was never
// scheduled.
func notFinished(name string, p *corev1.Pod, timeout time.Duration) error {
	why := ""
	if p != nil {
		for _, c := range p.Status.Conditions {
			if c.Type == corev1.PodScheduled && c.Status != corev1.ConditionTrue && c.Message != "" {
				why = ": " + c.Message
			}
		}
	}
	return fmt.Errorf("the probe pod %s did not finish within %s%s", name, timeout, why)
}

// pullFailure reports whether the pod's image cannot be pulled.
func pullFailure(p *corev1.Pod) (string, bool) {
	for _, c := range p.Status.ContainerStatuses {
		if w := c.State.Waiting; w != nil {
			switch w.Reason {
			case "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull":
				return strings.TrimSpace(w.Reason + " " + w.Message), true
			}
		}
	}
	return "", false
}

var (
	quoted      = regexp.MustCompile(`"[^"]*"`)
	pullDenied  = regexp.MustCompile(`(?i)\b(401|403|unauthorized|forbidden|denied|authentication required|no basic auth credentials)\b`)
	pullMissing = regexp.MustCompile(`(?i)\b(404|not found|manifest unknown|name unknown)\b`)
)

// pullError reads the cause out of a pull failure's message, which is the
// container runtime's text around the registry's answer. Quoted parts are
// left out: they are image names and URLs.
func pullError(why string) error {
	why = quoted.ReplaceAllString(why, "")
	switch {
	case pullDenied.MatchString(why):
		return ErrPullDenied
	case pullMissing.MatchString(why):
		return ErrImageMissing
	}
	return ErrNoImage
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// podFor builds the probe pod: restricted-profile, no ServiceAccount token, no
// retries, and a deadline so a stuck pod ends by itself.
func podFor(s PodSpec, timeout time.Duration) *corev1.Pod {
	args := []string{"probe", "--timeout", "10s"}
	for _, a := range s.Addrs {
		args = append(args, "--addr", a)
	}
	if len(s.Datastores) > 0 {
		// Settings and Secret references only: no credential.
		b, _ := json.Marshal(s.Datastores)
		args = append(args, "--datastores", string(b))
	}
	no, yes := false, true
	deadline := int64(timeout / time.Second)
	c := corev1.Container{
		Name: "probe", Image: s.Image, Args: args, Env: s.Env,
		ImagePullPolicy: corev1.PullIfNotPresent,
		SecurityContext: &corev1.SecurityContext{
			RunAsNonRoot: &yes, AllowPrivilegeEscalation: &no, ReadOnlyRootFilesystem: &yes,
			Capabilities:   &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m"), corev1.ResourceMemory: resource.MustParse("32Mi")},
			Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("200m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "ntctl-egress-probe-",
			Labels: map[string]string{
				"app.kubernetes.io/name":       "ntctl",
				"app.kubernetes.io/component":  Component,
				"app.kubernetes.io/managed-by": "ntctl",
			},
		},
		Spec: corev1.PodSpec{
			RestartPolicy:                corev1.RestartPolicyNever,
			AutomountServiceAccountToken: &no,
			ActiveDeadlineSeconds:        &deadline,
			EnableServiceLinks:           &no,
			NodeSelector:                 s.NodeSelector,
			Tolerations:                  s.Tolerations,
			Affinity:                     s.Affinity,
			HostAliases:                  s.HostAliases,
			Containers:                   []corev1.Container{c},
		},
	}
	for _, name := range s.PullSecrets {
		pod.Spec.ImagePullSecrets = append(pod.Spec.ImagePullSecrets, corev1.LocalObjectReference{Name: name})
	}
	pod.Spec.Volumes = append(pod.Spec.Volumes, s.Volumes...)
	pod.Spec.Containers[0].VolumeMounts = append(pod.Spec.Containers[0].VolumeMounts, s.Mounts...)
	if s.CASecret != "" {
		key := s.CAKey
		if key == "" {
			key = "ca.crt"
		}
		pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: "ca", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName: s.CASecret, Items: []corev1.KeyToPath{{Key: key, Path: "ca.crt"}},
		}}})
		pod.Spec.Containers[0].VolumeMounts = append(pod.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "ca", MountPath: caMount, ReadOnly: true})
		pod.Spec.Containers[0].Args = append(pod.Spec.Containers[0].Args, "--ca-file", caMount+"/ca.crt")
	}
	return pod
}
