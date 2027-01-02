// Package detect reads the facts about a cluster that an install depends on.
package detect

import (
	"context"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/NeuralTrust/ntctl/internal/gatewayapi"
)

// Cluster describes what an install can rely on.
type Cluster struct {
	Version             string
	Platform            string // openshift, aws, gcp, azure or kubernetes
	IngressClasses      []string
	DefaultIngressClass string
	StorageClasses      []string
	DefaultStorageClass string
	HasRoutes           bool
	// GatewayAPI is true when the cluster serves gateway.networking.k8s.io/v1.
	GatewayAPI bool
	// Gateways in every namespace; GatewaysRead is false when they could not
	// be listed (no dynamic client, or no permission).
	Gateways     []gatewayapi.Gateway
	GatewaysRead bool
	Nodes        int
	// Allocatable on schedulable nodes: CPU in millicores, memory in bytes.
	CPUMilli int64
	Memory   int64
	// NodeList holds each schedulable node, for checks that need to know
	// which pods can land where. UsageRead is false when the running pods
	// could not be listed, and every Node.Used is then empty.
	NodeList  []Node
	UsageRead bool
	// Autoscaling is true when the cluster runs Cluster Autoscaler or
	// Karpenter, so pods that do not fit now make it add nodes.
	Autoscaling bool
	// AutoscalerAtMax is true when Cluster Autoscaler reports every node
	// group it manages at its maximum size, so it cannot add a node. It stays
	// false when that is unknown, or when Karpenter can add nodes too.
	AutoscalerAtMax bool
}

// Node is a schedulable node: what it offers, what it repels, and what the
// pods already running on it request.
type Node struct {
	Name     string
	Labels   map[string]string
	Taints   []corev1.Taint
	CPUMilli int64
	Memory   int64
	// GPU is the node's allocatable nvidia.com/gpu: its GPUs, or its GPU
	// slots when the device plugin shares each GPU (MPS or time-slicing).
	// It is 0 on a node where the device plugin does not run.
	GPU int64
	// Used is what running pods request on this node, by namespace, so an
	// upgrade can leave out the release's own pods.
	Used map[string]Usage
}

// Usage is requested CPU (millicores), memory (bytes) and nvidia.com/gpu.
type Usage struct {
	CPUMilli int64
	Memory   int64
	GPU      int64
}

// GPUResource is the extended resource the NVIDIA device plugin advertises.
const GPUResource corev1.ResourceName = "nvidia.com/gpu"

// ContainerGPU is the nvidia.com/gpu a container asks for. An extended
// resource is set in limits, and requests, when given, must equal them.
func ContainerGPU(r corev1.ResourceRequirements) int64 {
	if q, ok := r.Limits[GPUResource]; ok {
		return q.Value()
	}
	if q, ok := r.Requests[GPUResource]; ok {
		return q.Value()
	}
	return 0
}

const (
	defaultIngressAnnotation = "ingressclass.kubernetes.io/is-default-class"
	defaultStorageAnnotation = "storageclass.kubernetes.io/is-default-class"
	betaStorageAnnotation    = "storageclass.beta.kubernetes.io/is-default-class"
)

// Inspect queries the cluster. It needs only read access. dyn may be nil; the
// Gateways are then left unread.
func Inspect(ctx context.Context, cs kubernetes.Interface, dyn dynamic.Interface) (*Cluster, error) {
	c := &Cluster{}
	v, err := cs.Discovery().ServerVersion()
	if err != nil {
		return nil, fmt.Errorf("reaching the cluster: %w", err)
	}
	c.Version = v.GitVersion

	groups, err := cs.Discovery().ServerGroups()
	if err != nil {
		return nil, fmt.Errorf("listing API groups: %w", err)
	}
	for _, g := range groups.Groups {
		if g.Name == "route.openshift.io" {
			c.HasRoutes = true
		}
		if g.Name == "karpenter.sh" {
			c.Autoscaling = true
		}
		if g.Name == gatewayapi.Group {
			for _, v := range g.Versions {
				c.GatewayAPI = c.GatewayAPI || v.Version == "v1"
			}
		}
	}
	if c.GatewayAPI && dyn != nil {
		// A Gateway list forbidden by RBAC leaves GatewaysRead false rather
		// than failing: the checks that need it say they could not look.
		if gws, err := gatewayapi.ListGateways(ctx, dyn); err == nil {
			c.Gateways, c.GatewaysRead = gws, true
		}
	}

	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing nodes: %w", err)
	}
	for i := range nodes.Items {
		n := &nodes.Items[i]
		if !schedulable(n) {
			continue
		}
		c.Nodes++
		c.CPUMilli += n.Status.Allocatable.Cpu().MilliValue()
		c.Memory += n.Status.Allocatable.Memory().Value()
		gpu := n.Status.Allocatable[GPUResource]
		c.NodeList = append(c.NodeList, Node{
			Name: n.Name, Labels: n.Labels, Taints: n.Spec.Taints,
			CPUMilli: n.Status.Allocatable.Cpu().MilliValue(), Memory: n.Status.Allocatable.Memory().Value(),
			GPU:  gpu.Value(),
			Used: map[string]Usage{},
		})
	}
	c.Platform = platform(c.HasRoutes, nodes.Items)
	c.UsageRead = usage(ctx, cs, c.NodeList)
	// Cluster Autoscaler, managed or not, publishes its state here.
	if cm, err := cs.CoreV1().ConfigMaps("kube-system").Get(ctx, "cluster-autoscaler-status", metav1.GetOptions{}); err == nil {
		c.AutoscalerAtMax = !c.Autoscaling && atMax(cm.Data["status"])
		c.Autoscaling = true
	}

	ics, err := cs.NetworkingV1().IngressClasses().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing ingress classes: %w", err)
	}
	for _, ic := range ics.Items {
		c.IngressClasses = append(c.IngressClasses, ic.Name)
		if ic.Annotations[defaultIngressAnnotation] == "true" {
			c.DefaultIngressClass = ic.Name
		}
	}

	scs, err := cs.StorageV1().StorageClasses().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing storage classes: %w", err)
	}
	for _, sc := range scs.Items {
		c.StorageClasses = append(c.StorageClasses, sc.Name)
		if sc.Annotations[defaultStorageAnnotation] == "true" || sc.Annotations[betaStorageAnnotation] == "true" {
			c.DefaultStorageClass = sc.Name
		}
	}
	sort.Strings(c.IngressClasses)
	sort.Strings(c.StorageClasses)
	return c, nil
}

// atMax reports whether Cluster Autoscaler's status lists node groups and all
// of them are at their maximum size. The status is YAML since version 1.30;
// the plain text of older versions reads as unknown.
func atMax(status string) bool {
	var s struct {
		NodeGroups []struct {
			Health struct {
				Target int `json:"cloudProviderTarget"`
				Max    int `json:"maxSize"`
			} `json:"health"`
		} `json:"nodeGroups"`
	}
	if err := yaml.Unmarshal([]byte(status), &s); err != nil {
		return false
	}
	for _, g := range s.NodeGroups {
		if g.Health.Target < g.Health.Max {
			return false
		}
	}
	return len(s.NodeGroups) > 0
}

// NamespaceLabels returns a namespace's labels, the ones a Gateway listener's
// allowedRoutes selector sees. A namespace that does not exist yet gets only
// the kubernetes.io/metadata.name label the API server adds on creation.
func NamespaceLabels(ctx context.Context, cs kubernetes.Interface, ns string) (map[string]string, error) {
	out := map[string]string{"kubernetes.io/metadata.name": ns}
	n, err := cs.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading namespace %s: %w", ns, err)
	}
	for k, v := range n.Labels {
		out[k] = v
	}
	return out, nil
}

// platform maps the cluster to the chart's global.platform values.
func platform(hasRoutes bool, nodes []corev1.Node) string {
	if hasRoutes {
		return "openshift"
	}
	for _, n := range nodes {
		switch id := n.Spec.ProviderID; {
		case strings.HasPrefix(id, "aws://"):
			return "aws"
		case strings.HasPrefix(id, "gce://"):
			return "gcp"
		case strings.HasPrefix(id, "azure://"):
			return "azure"
		}
	}
	return "kubernetes"
}

// schedulable leaves out cordoned and control-plane nodes. Other taints (GPU
// pools, for example) are kept: workloads that need those nodes tolerate them.
// usage adds what running pods request to the nodes they run on. A cluster
// that forbids listing pods everywhere returns false and leaves Used empty.
func usage(ctx context.Context, cs kubernetes.Interface, nodes []Node) bool {
	pods, err := cs.CoreV1().Pods("").List(ctx, metav1.ListOptions{FieldSelector: "status.phase!=Succeeded,status.phase!=Failed"})
	if err != nil {
		return false
	}
	byName := make(map[string]*Node, len(nodes))
	for i := range nodes {
		byName[nodes[i].Name] = &nodes[i]
	}
	for _, p := range pods.Items {
		n := byName[p.Spec.NodeName]
		if n == nil || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		u := n.Used[p.Namespace]
		for _, c := range p.Spec.Containers {
			u.CPUMilli += c.Resources.Requests.Cpu().MilliValue()
			u.Memory += c.Resources.Requests.Memory().Value()
			u.GPU += ContainerGPU(c.Resources)
		}
		u.CPUMilli += p.Spec.Overhead.Cpu().MilliValue()
		u.Memory += p.Spec.Overhead.Memory().Value()
		n.Used[p.Namespace] = u
	}
	return true
}

func schedulable(n *corev1.Node) bool {
	if n.Spec.Unschedulable {
		return false
	}
	for _, t := range n.Spec.Taints {
		if t.Key == "node-role.kubernetes.io/control-plane" || t.Key == "node-role.kubernetes.io/master" {
			return false
		}
	}
	return true
}
