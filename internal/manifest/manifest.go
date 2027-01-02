// Package manifest reads a rendered release and reports what it needs from the
// cluster, so preflight checks follow the chart rather than duplicating it.
package manifest

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/yaml"

	"github.com/NeuralTrust/ntctl/internal/gatewayapi"
	"github.com/NeuralTrust/ntctl/internal/values"
)

// Object is one rendered document.
type Object map[string]any

// apiVersion returns the object's apiVersion.
func apiVersion(o Object) string { s, _ := o["apiVersion"].(string); return s }

// Kind returns the object's kind.
func (o Object) Kind() string { s, _ := o["kind"].(string); return s }

// Name returns metadata.name.
func (o Object) Name() string { s, _ := dig(o, "metadata", "name").(string); return s }

// Parse splits a rendered manifest stream into objects.
func Parse(rendered string) ([]Object, error) {
	var out []Object
	for _, doc := range strings.Split("\n"+rendered, "\n---") {
		if strings.TrimSpace(doc) == "" {
			continue
		}
		var o Object
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			return nil, fmt.Errorf("parsing rendered manifest: %w", err)
		}
		if o != nil && o.Kind() != "" {
			out = append(out, o)
		}
	}
	return out, nil
}

// SecretRef is a Secret a workload depends on.
type SecretRef struct {
	Name string
	Key  string // empty when the whole Secret is used
	By   string // Kind/name of the first object that references it
}

// Needs summarises what a release requires from the cluster.
type Needs struct {
	// Secrets referenced by workloads that the release does not create itself.
	Secrets []SecretRef
	// PullSecrets named in imagePullSecrets that the release does not create.
	PullSecrets []string
	// StorageClasses requested explicitly; DefaultStorage is true when any
	// claim relies on the cluster default.
	StorageClasses []string
	DefaultStorage bool
	// IngressClasses requested explicitly; DefaultIngress is true when any
	// Ingress relies on the cluster default.
	IngressClasses []string
	DefaultIngress bool
	Routes         bool
	// HTTPRoutes is true when the release renders Gateway API HTTPRoutes;
	// Gateways are the parents they name, with the namespace left empty when
	// it is the release's own.
	HTTPRoutes bool
	Gateways   []gatewayapi.ParentRef
	// Requested CPU (millicores) and memory (bytes), replicas included.
	CPUMilli int64
	Memory   int64
	// Groups split those requests by where the pods may run: workloads with
	// the same nodeSelector and tolerations share a group.
	Groups []PodGroup
	// LoadBalancers are the Services of type LoadBalancer the release
	// renders, which the cloud gives an address of their own.
	LoadBalancers []LoadBalancer
	// Dials are the control-plane addresses (host:port) a data plane dials
	// from inside the cluster, such as its config-sync and DataBridge
	// endpoints. Cluster-local names are left out.
	Dials []string
	// Egress is every address outside the cluster the release dials: Dials,
	// the HTTPS endpoints its OpenTelemetry exporters send to, and the
	// NeuralTrust endpoints the watchdog sends support telemetry to.
	Egress []string
	// SupportEgress are the addresses in Egress that only support telemetry
	// uses: the platform runs without them.
	SupportEgress []string
	// Email is how the console sends mail, nil when the release has no
	// console. Its address is not in Egress.
	Email *Email
}

// exporterEndpoint matches an `endpoint: https://...` line of a collector
// configuration held in a ConfigMap.
var exporterEndpoint = regexp.MustCompile(`(?m)^\s*endpoint:\s*["']?(https://[^"'\s]+)`)

// exporterAddrs returns the external host:port of each HTTPS exporter
// endpoint in a collector configuration.
func exporterAddrs(config string) []string {
	var out []string
	for _, m := range exporterEndpoint.FindAllStringSubmatch(config, -1) {
		u, err := url.Parse(m[1])
		if err != nil || u.Hostname() == "" || strings.Contains(u.Host, "${") {
			continue
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		if addr := net.JoinHostPort(u.Hostname(), port); external(addr) {
			out = append(out, addr)
		}
	}
	return out
}

// dialKeys are the environment variables and ConfigMap keys that carry a
// control-plane address a data plane dials.
var dialKeys = map[string]bool{"CONFIG_SYNC_GRPC_ENDPOINT": true, "DATABRIDGE_ADDR": true}

// console is the workload that carries the dialKeys without dialing them. In
// a central control plane they are its own public addresses, which the console
// prints in the install snippets for hybrid data planes. Their certificates
// come from the chart's private CA, and before the first install the names do
// not resolve yet.
const console = "Deployment/control-plane-app"

// supportAddrs returns the addresses the watchdog sends support telemetry to
// when config, a ConfigMap value, is its configuration with the forwarder on.
// The configuration names only the region: the watchdog builds the hosts, and
// so does this.
func supportAddrs(config string) []string {
	if !strings.Contains(config, "supportTelemetry:") {
		return nil
	}
	var c struct {
		SupportTelemetry struct {
			Enabled bool   `json:"enabled"`
			Region  string `json:"region"`
		} `json:"supportTelemetry"`
	}
	if err := yaml.Unmarshal([]byte(config), &c); err != nil || !c.SupportTelemetry.Enabled {
		return nil
	}
	domain := values.RegionDomain(c.SupportTelemetry.Region)
	if domain == "" {
		return nil
	}
	return []string{"databridge." + domain + ":443", "telemetry." + domain + ":443"}
}

// external reports whether addr names a host outside the cluster: a dotted
// DNS name that is neither cluster-local nor an IP address.
func external(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return strings.Contains(host, ".") && net.ParseIP(host) == nil &&
		!strings.HasSuffix(host, ".svc") && !strings.HasSuffix(host, ".cluster.local") && !strings.Contains(host, ".svc.")
}

// LoadBalancer is a Service of type LoadBalancer and its annotations, which
// decide on most clouds whether its address is private.
type LoadBalancer struct {
	Name        string
	Annotations map[string]string
}

// PodGroup is the requests of workloads that can run on the same nodes.
type PodGroup struct {
	NodeSelector map[string]string
	Tolerations  []corev1.Toleration
	Workloads    []string
	// CPUMilli and Memory are the group's total requests, and GPU its total
	// nvidia.com/gpu.
	CPUMilli int64
	Memory   int64
	GPU      int64
	// Pods are each workload's requests for one pod, which must fit a single
	// node: its CPU and its memory together.
	Pods []Pod
}

// Pod is the requests of one pod of a workload.
type Pod struct {
	Workload string
	// Replicas is how many of this pod the workload runs.
	Replicas int64
	CPUMilli int64
	Memory   int64
	// GPU is the pod's nvidia.com/gpu: GPUs, or GPU slots when the device
	// plugin shares each GPU.
	GPU int64
	// Surge is how many pods a rolling update of the workload runs on top of
	// its replicas while old pods still hold their requests: a Deployment's
	// maxSurge (25% of replicas, rounded up, by default), and 0 for the
	// Recreate strategy and for every other kind. A StatefulSet replaces its
	// pods in place, and a DaemonSet's surge is per node, so neither adds a
	// pod to a pool's total.
	Surge int64
	// PriorityClass is the pod's priorityClassName, or "".
	PriorityClass string
}

// surge is a workload's Pod.Surge for its replica count.
func surge(o Object, replicas int64) int64 {
	if o.Kind() != "Deployment" || replicas <= 0 {
		return 0
	}
	if t, _ := dig(o, "spec", "strategy", "type").(string); t == "Recreate" {
		return 0
	}
	return scaledInt(dig(o, "spec", "strategy", "rollingUpdate", "maxSurge"), replicas, "25%")
}

// scaledInt resolves an int-or-percent field such as maxSurge against the
// replica count, rounding a percentage up as the Deployment controller does
// for maxSurge. A missing field takes def; an unreadable one counts as 0.
func scaledInt(v any, replicas int64, def string) int64 {
	var s string
	switch x := v.(type) {
	case nil:
		s = def
	case float64:
		return max(int64(x), 0)
	case int64:
		return max(x, 0)
	case int:
		return max(int64(x), 0)
	case string:
		s = strings.TrimSpace(x)
	default:
		return 0
	}
	if pct, ok := strings.CutSuffix(s, "%"); ok {
		n, err := strconv.ParseInt(pct, 10, 64)
		if err != nil || n <= 0 {
			return 0
		}
		return (replicas*n + 99) / 100
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// Rolled returns the workloads (Kind/name, as in Pod.Workload) that an
// upgrade from current to planned rolls: those in both whose pod template
// changes. A workload new in planned has no old pods to surge past, and one
// whose template is unchanged is not restarted, so neither is listed.
func Rolled(current, planned []Object) map[string]bool {
	before := map[string]any{}
	for _, o := range current {
		if workloadKinds[o.Kind()] {
			before[o.Kind()+"/"+o.Name()] = template(o)
		}
	}
	out := map[string]bool{}
	for _, o := range planned {
		if !workloadKinds[o.Kind()] {
			continue
		}
		key := o.Kind() + "/" + o.Name()
		if old, ok := before[key]; ok && !reflect.DeepEqual(old, template(o)) {
			out[key] = true
		}
	}
	return out
}

// template is a workload's pod template, the part whose change rolls it.
func template(o Object) any {
	if o.Kind() == "CronJob" {
		return dig(o, "spec", "jobTemplate", "spec", "template")
	}
	return dig(o, "spec", "template")
}

// gpuResource is the extended resource the NVIDIA device plugin advertises.
const gpuResource = "nvidia.com/gpu"

// gpus is the nvidia.com/gpu a container asks for. An extended resource is
// set in limits, and requests, when given, must equal them.
func gpus(c any) int64 {
	if v := dig(c, "resources", "limits", gpuResource); v != nil {
		return quantity(v, false)
	}
	return quantity(dig(c, "resources", "requests", gpuResource), false)
}

var workloadKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true, "Job": true, "CronJob": true}

// EmailEgress is the address only email uses, as a list; empty when there
// is none, or when the release dials it for something else too.
func (n Needs) EmailEgress() []string {
	if n.Email == nil || n.Email.Addr == "" || slices.Contains(n.Egress, n.Email.Addr) {
		return nil
	}
	return []string{n.Email.Addr}
}

// Analyse walks the objects and collects their needs.
func Analyse(objs []Object) Needs {
	created := map[string]bool{}
	for _, o := range objs {
		if o.Kind() == "Secret" {
			created[o.Name()] = true
		}
		for _, name := range hookWrites(o) {
			created[name] = true
		}
	}
	n := Needs{Email: email(objs, created)}
	secrets := map[string]SecretRef{}
	pull := map[string]bool{}
	storage := map[string]bool{}
	ingress := map[string]bool{}
	gateways := map[gatewayapi.ParentRef]bool{}
	groups := map[string]*PodGroup{}
	var groupOrder []string
	dials := map[string]bool{}
	egress := map[string]bool{}
	support := map[string]bool{}
	dial := func(key string, v any) {
		if addr, _ := v.(string); dialKeys[key] && external(strings.TrimSpace(addr)) {
			dials[strings.TrimSpace(addr)] = true
		}
	}

	for _, o := range objs {
		kind := o.Kind()
		by := kind + "/" + o.Name()
		switch {
		case kind == "PersistentVolumeClaim":
			noteClass(dig(o, "spec", "storageClassName"), storage, &n.DefaultStorage)
		case kind == "Ingress":
			noteClass(dig(o, "spec", "ingressClassName"), ingress, &n.DefaultIngress)
		case kind == "Route":
			n.Routes = true
		case kind == "ConfigMap":
			if d, ok := o["data"].(map[string]any); ok {
				for k, v := range d {
					dial(k, v)
					if text, ok := v.(string); ok {
						for _, a := range exporterAddrs(text) {
							egress[a] = true
						}
						for _, a := range supportAddrs(text) {
							support[a] = true
						}
					}
				}
			}
		case kind == "Service" && dig(o, "spec", "type") == "LoadBalancer":
			lb := LoadBalancer{Name: o.Name(), Annotations: map[string]string{}}
			if m, ok := dig(o, "metadata", "annotations").(map[string]any); ok {
				for k, v := range m {
					lb.Annotations[k] = fmt.Sprint(v)
				}
			}
			n.LoadBalancers = append(n.LoadBalancers, lb)
		case kind == "HTTPRoute" && strings.HasPrefix(apiVersion(o), gatewayapi.Group+"/"):
			n.HTTPRoutes = true
			for _, p := range list(dig(o, "spec", "parentRefs")) {
				group, _ := dig(p, "group").(string)
				pk, _ := dig(p, "kind").(string)
				if (group != "" && group != gatewayapi.Group) || (pk != "" && pk != "Gateway") {
					continue
				}
				ref := gatewayapi.ParentRef{}
				ref.Name, _ = dig(p, "name").(string)
				ref.Namespace, _ = dig(p, "namespace").(string)
				ref.SectionName, _ = dig(p, "sectionName").(string)
				if !gateways[ref] {
					gateways[ref] = true
					n.Gateways = append(n.Gateways, ref)
				}
			}
		case workloadKinds[kind]:
			pod := podSpec(o)
			if pod == nil {
				continue
			}
			for _, vct := range list(dig(o, "spec", "volumeClaimTemplates")) {
				noteClass(dig(vct, "spec", "storageClassName"), storage, &n.DefaultStorage)
			}
			for _, ps := range list(pod["imagePullSecrets"]) {
				if name, _ := dig(ps, "name").(string); name != "" && !created[name] {
					pull[name] = true
				}
			}
			for _, v := range list(pod["volumes"]) {
				name, _ := dig(v, "secret", "secretName").(string)
				optional, _ := dig(v, "secret", "optional").(bool)
				addSecret(secrets, created, name, "", optional, by)
			}
			replicas := int64(1)
			if kind == "Deployment" || kind == "StatefulSet" {
				if r, ok := dig(o, "spec", "replicas").(float64); ok {
					replicas = int64(r)
				}
			}
			var podCPU, podMem, podGPU int64
			for _, field := range []string{"initContainers", "containers"} {
				for _, c := range list(pod[field]) {
					for _, e := range list(dig(c, "env")) {
						if k, _ := dig(e, "name").(string); k != "" && by != console {
							dial(k, dig(e, "value"))
						}
						name, _ := dig(e, "valueFrom", "secretKeyRef", "name").(string)
						key, _ := dig(e, "valueFrom", "secretKeyRef", "key").(string)
						optional, _ := dig(e, "valueFrom", "secretKeyRef", "optional").(bool)
						addSecret(secrets, created, name, key, optional, by)
					}
					for _, e := range list(dig(c, "envFrom")) {
						name, _ := dig(e, "secretRef", "name").(string)
						optional, _ := dig(e, "secretRef", "optional").(bool)
						addSecret(secrets, created, name, "", optional, by)
					}
					if field == "containers" && kind != "Job" && kind != "CronJob" {
						podCPU += quantity(dig(c, "resources", "requests", "cpu"), true)
						podMem += quantity(dig(c, "resources", "requests", "memory"), false)
						podGPU += gpus(c)
					}
				}
			}
			if podCPU+podMem+podGPU > 0 {
				n.CPUMilli += replicas * podCPU
				n.Memory += replicas * podMem
				g := group(groups, &groupOrder, pod)
				g.Workloads = append(g.Workloads, by)
				g.CPUMilli += replicas * podCPU
				g.Memory += replicas * podMem
				g.GPU += replicas * podGPU
				class, _ := dig(pod, "priorityClassName").(string)
				g.Pods = append(g.Pods, Pod{Workload: by, Replicas: replicas, CPUMilli: podCPU, Memory: podMem, GPU: podGPU, Surge: surge(o, replicas), PriorityClass: class})
			}
		}
	}
	for _, r := range secrets {
		n.Secrets = append(n.Secrets, r)
	}
	sort.Slice(n.Secrets, func(i, j int) bool {
		if n.Secrets[i].Name != n.Secrets[j].Name {
			return n.Secrets[i].Name < n.Secrets[j].Name
		}
		return n.Secrets[i].Key < n.Secrets[j].Key
	})
	for _, k := range groupOrder {
		n.Groups = append(n.Groups, *groups[k])
	}
	n.Dials = keys(dials)
	for a := range dials {
		egress[a] = true
	}
	for a := range support {
		if egress[a] {
			delete(support, a)
			continue
		}
		egress[a] = true
	}
	n.Egress = keys(egress)
	n.SupportEgress = keys(support)
	n.PullSecrets = keys(pull)
	n.StorageClasses = keys(storage)
	n.IngressClasses = keys(ingress)
	return n
}

// writeVerbs are the verbs that let a hook fill in a Secret.
var writeVerbs = map[string]bool{"create": true, "patch": true, "update": true, "*": true}

// hookWrites returns the Secrets a pre-install hook Role lets its Job write,
// by name: the chart generates key material such as a signing key pair in a
// hook, so those Secrets exist before any workload starts although the chart
// renders none of them.
func hookWrites(o Object) []string {
	if o.Kind() != "Role" {
		return nil
	}
	hook, _ := dig(o, "metadata", "annotations", "helm.sh/hook").(string)
	if !slices.Contains(strings.Split(strings.ReplaceAll(hook, " ", ""), ","), "pre-install") {
		return nil
	}
	var out []string
	for _, rule := range list(dig(o, "rules")) {
		if !slices.Contains(list(dig(rule, "resources")), any("secrets")) {
			continue
		}
		writes := false
		for _, v := range list(dig(rule, "verbs")) {
			if s, _ := v.(string); writeVerbs[s] {
				writes = true
			}
		}
		if !writes {
			continue
		}
		for _, n := range list(dig(rule, "resourceNames")) {
			if s, _ := n.(string); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// PullSecrets lists the imagePullSecrets the workloads and ServiceAccounts in
// objs name, once each.
func PullSecrets(objs []Object) []string {
	var out []string
	add := func(ps any) {
		for _, p := range list(ps) {
			if name, _ := dig(p, "name").(string); name != "" && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	for _, o := range objs {
		switch {
		case o.Kind() == "ServiceAccount":
			add(o["imagePullSecrets"])
		case workloadKinds[o.Kind()]:
			add(podSpec(o)["imagePullSecrets"])
		}
	}
	return out
}

// Reference is a workload's use of a Secret, optional ones included.
type Reference struct {
	SecretRef
	Optional bool
}

// References lists every Secret, and key, the workloads in objs read, once
// per Secret and key, in the order met: env secretKeyRef, envFrom and secret
// volumes, projected ones included.
func References(objs []Object) []Reference {
	var out []Reference
	seen := map[string]bool{}
	add := func(name, key string, optional bool, by string) {
		if name == "" || seen[name+"/"+key] {
			return
		}
		seen[name+"/"+key] = true
		out = append(out, Reference{SecretRef: SecretRef{Name: name, Key: key, By: by}, Optional: optional})
	}
	for _, o := range objs {
		if !workloadKinds[o.Kind()] {
			continue
		}
		pod := podSpec(o)
		by := o.Kind() + "/" + o.Name()
		for _, v := range list(pod["volumes"]) {
			name, _ := dig(v, "secret", "secretName").(string)
			optional, _ := dig(v, "secret", "optional").(bool)
			add(name, "", optional, by)
			for _, p := range list(dig(v, "projected", "sources")) {
				name, _ := dig(p, "secret", "name").(string)
				optional, _ := dig(p, "secret", "optional").(bool)
				add(name, "", optional, by)
			}
		}
		for _, field := range []string{"initContainers", "containers"} {
			for _, c := range list(pod[field]) {
				for _, e := range list(dig(c, "env")) {
					name, _ := dig(e, "valueFrom", "secretKeyRef", "name").(string)
					key, _ := dig(e, "valueFrom", "secretKeyRef", "key").(string)
					optional, _ := dig(e, "valueFrom", "secretKeyRef", "optional").(bool)
					add(name, key, optional, by)
				}
				for _, e := range list(dig(c, "envFrom")) {
					name, _ := dig(e, "secretRef", "name").(string)
					optional, _ := dig(e, "secretRef", "optional").(bool)
					add(name, "", optional, by)
				}
			}
		}
	}
	return out
}

func addSecret(acc map[string]SecretRef, created map[string]bool, name, key string, optional bool, by string) {
	if name == "" || optional || created[name] {
		return
	}
	id := name + "/" + key
	if _, seen := acc[id]; !seen {
		acc[id] = SecretRef{Name: name, Key: key, By: by}
	}
}

func noteClass(v any, acc map[string]bool, usesDefault *bool) {
	if s, _ := v.(string); s != "" {
		acc[s] = true
		return
	}
	*usesDefault = true
}

// group returns the PodGroup for a pod's nodeSelector and tolerations,
// creating it on first use.
func group(groups map[string]*PodGroup, order *[]string, pod map[string]any) *PodGroup {
	var g PodGroup
	if sel, ok := pod["nodeSelector"].(map[string]any); ok && len(sel) > 0 {
		g.NodeSelector = map[string]string{}
		for k, v := range sel {
			g.NodeSelector[k] = fmt.Sprint(v)
		}
	}
	if raw, ok := pod["tolerations"]; ok {
		if b, err := json.Marshal(raw); err == nil {
			_ = json.Unmarshal(b, &g.Tolerations) // a malformed toleration is skipped, as the scheduler would reject it
		}
	}
	keyBytes, _ := json.Marshal([]any{g.NodeSelector, g.Tolerations}) // map keys marshal sorted
	key := string(keyBytes)
	if existing, ok := groups[key]; ok {
		return existing
	}
	groups[key] = &g
	*order = append(*order, key)
	return &g
}

// PodSpec is the pod template's spec of a workload, or nil for other kinds.
func (o Object) PodSpec() map[string]any { return podSpec(o) }

func podSpec(o Object) map[string]any {
	if o.Kind() == "CronJob" {
		m, _ := dig(o, "spec", "jobTemplate", "spec", "template", "spec").(map[string]any)
		return m
	}
	m, _ := dig(o, "spec", "template", "spec").(map[string]any)
	return m
}

func quantity(v any, cpu bool) int64 {
	s := fmt.Sprint(v)
	if v == nil || s == "" {
		return 0
	}
	q, err := resource.ParseQuantity(s)
	if err != nil {
		return 0
	}
	if cpu {
		return q.MilliValue()
	}
	return q.Value()
}

func dig(v any, path ...string) any {
	for _, p := range path {
		if o, ok := v.(Object); ok {
			v = map[string]any(o)
		}
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}

func list(v any) []any { l, _ := v.([]any); return l }

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
