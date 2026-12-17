// Package doctor diagnoses a running install. It runs the preflight checks
// against what is deployed, then looks at what goes wrong at runtime: images
// that do not pull, missing Secrets, crashing or OOM-killed containers, pods
// that cannot be scheduled, volumes and hook Jobs that never finish, and
// endpoints without an address. Every finding carries a code and a fix. It
// changes nothing in the cluster.
package doctor

import (
	"bufio"
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	rcommon "helm.sh/helm/v4/pkg/release/common"
	release "helm.sh/helm/v4/pkg/release/v1"

	"github.com/NeuralTrust/ntctl/internal/detect"
	"github.com/NeuralTrust/ntctl/internal/gatewayapi"
	"github.com/NeuralTrust/ntctl/internal/generator"
	"github.com/NeuralTrust/ntctl/internal/manifest"
	"github.com/NeuralTrust/ntctl/internal/openshift"
	"github.com/NeuralTrust/ntctl/internal/preflight"
	"github.com/NeuralTrust/ntctl/internal/redact"
	"github.com/NeuralTrust/ntctl/internal/secrets"
	"github.com/NeuralTrust/ntctl/internal/values"
)

// Input is what the diagnosis looks at.
type Input struct {
	Clientset kubernetes.Interface
	// Dynamic reads Gateway API objects; nil skips those checks.
	Dynamic   dynamic.Interface
	Namespace string
	Release   string
	// Current is the deployed release, nil when there is none.
	Current *release.Release
	Cluster *detect.Cluster
	// LogLines is how many log lines a crashing container's finding carries.
	LogLines int64
	// ReadRunningLogs reads the recent log of every running container, to
	// find a datastore refusing its login (NT-DR-027). Off in the install
	// wait loop, which polls.
	ReadRunningLogs bool
	// Now is the time readiness is judged at; nil means time.Now.
	Now func() time.Time
}

// dedicated reports whether the release is a dedicated data plane.
func dedicated(in Input) bool {
	return in.Current != nil && values.DeploymentMode(in.Current.Config) == values.Dedicated
}

func (in Input) now() time.Time {
	if in.Now != nil {
		return in.Now()
	}
	return time.Now()
}

// Run returns every finding, most important first within each area.
func Run(ctx context.Context, in Input) ([]preflight.Result, error) {
	if in.LogLines == 0 {
		in.LogLines = 10
	}
	out := []preflight.Result{releaseCheck(in)}
	if in.Current != nil {
		pre, err := deployedChecks(ctx, in)
		if err != nil {
			return nil, err
		}
		out = append(out, pre...)
	}
	pods, err := in.Clientset.CoreV1().Pods(in.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing pods: %w", err)
	}
	current, stale := currentRevision(ctx, in, pods.Items)
	out = append(out, podFindings(ctx, in, current, stale)...)
	out = append(out, admissionFindings(ctx, in)...)
	more, err := resourceFindings(ctx, in)
	if err != nil {
		return nil, err
	}
	out = append(out, more...)
	// A failed release with nothing else wrong points at the evidence, not
	// at findings that are not there.
	if _, conflict := conflicted(in.Current); in.Current != nil && in.Current.Info != nil && in.Current.Info.Status == rcommon.StatusFailed && !interrupted(in.Current) && !conflict && !preflight.Failed(out[1:]) {
		out[0].Fix = "No other finding explains it. `ntctl support-bundle` collects the logs and events for NeuralTrust support; once the cause is fixed, run `ntctl upgrade` to apply the release again."
	}
	// Log lines and events can carry credentials; they are printed, so they
	// go through the same redaction as a support bundle.
	for i := range out {
		for j, d := range out[i].Detail {
			out[i].Detail[j] = redact.Text(d)
		}
	}
	return out, nil
}

// missingSecretPattern finds the Secret a container cannot start without, in
// the kubelet's "secret "x" not found" and "couldn't find key k in Secret
// ns/x".
var missingSecretPattern = regexp.MustCompile(`secret "([^"]+)" not found|in Secret [^/\s]+/(\S+)`)

func missingSecret(msg string) string {
	m := missingSecretPattern.FindStringSubmatch(msg)
	switch {
	case m == nil:
		return ""
	case m[1] != "":
		return m[1]
	}
	return m[2]
}

// generatorFix is NT-DR-011's fix when the missing Secret is one the chart's
// secrets generator writes: the hook did not run, or failed.
func generatorFix(name string) string {
	return name + " is created by the chart's secrets generator, a Job that runs as a pre-install and pre-upgrade hook. " +
		"It did not run: the release was applied with --no-hooks, or by a tool that skips Helm hooks; or it failed (see NT-DR-021). " +
		"`ntctl upgrade` runs it again. Argo CD and Flux run it when hooks are left on. A tool that cannot run hooks needs the Secret " +
		"created beforehand: `ntctl secrets create` makes the ones the generator would."
}

// hooks parses a release's hooks; a hook that does not parse is skipped, as
// it says nothing about what the release reads.
func hooks(rel *release.Release) []manifest.Object {
	if rel == nil {
		return nil
	}
	var out []manifest.Object
	for _, h := range rel.Hooks {
		if objs, err := manifest.Parse(h.Manifest); err == nil {
			out = append(out, objs...)
		}
	}
	return out
}

// leftovers reports the Secrets an earlier revision or the secrets generator
// made that nothing in the release reads any more. Upgrades keep them on
// purpose, so this is information, never a failure, and ntctl deletes none.
// While the generator's own Secret is still missing, the old ones may be
// where it copies credentials from, so none is reported.
func leftovers(ctx context.Context, in Input) (*preflight.Result, error) {
	if in.Current == nil {
		return nil, nil
	}
	objs, err := manifest.Parse(in.Current.Manifest)
	if err != nil {
		return nil, fmt.Errorf("reading the deployed manifest: %w", err)
	}
	hk := hooks(in.Current)
	needed := map[string]bool{}
	for _, name := range generator.Writes(hk) {
		needed[name] = true
	}
	why := "Nothing needs to change: upgrades keep them on purpose."
	if t := generator.Target(hk); t != "" {
		if _, err := in.Clientset.CoreV1().Secrets(in.Namespace).Get(ctx, t, metav1.GetOptions{}); err != nil {
			return nil, nil
		}
		why = "Nothing needs to change: upgrades keep them on purpose, and the secrets generator has copied what it needed from them into " + t + "."
	}
	all := append(append([]manifest.Object{}, objs...), hk...)
	for _, o := range all {
		if o.Kind() == "Secret" {
			needed[o.Name()] = true
		}
	}
	for _, r := range manifest.References(all) {
		needed[r.Name] = true
	}
	for _, name := range manifest.PullSecrets(all) {
		needed[name] = true
	}
	list, err := in.Clientset.CoreV1().Secrets(in.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing Secrets: %w", err)
	}
	var names []string
	for i := range list.Items {
		sec := &list.Items[i]
		ours := sec.Annotations["meta.helm.sh/release-name"] == in.Current.Name || sec.Labels["app.kubernetes.io/instance"] == in.Current.Name || generator.Owns(sec)
		if ours && !needed[sec.Name] && sec.Type != "helm.sh/release.v1" {
			names = append(names, sec.Name)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	sort.Strings(names)
	return &preflight.Result{
		Code: "NT-DR-024", Check: "leftovers", Severity: preflight.OK,
		Message: fmt.Sprintf("%d Secrets from earlier chart versions are no longer read: %s", len(names), strings.Join(names, ", ")),
		Fix: why + " To remove them: kubectl -n " + in.Namespace + " delete secret " + strings.Join(names, " ") + ". " +
			"A rollback to a revision that still read one stops until it is restored.",
	}, nil
}

// argoTracking is the annotation Argo CD sets on every object an Application
// manages (annotation-based tracking, the default since Argo CD 3).
const argoTracking = "argocd.argoproj.io/tracking-id"

// rerendered reports an install whose chart still renders its generated
// credentials into platform-secrets while something other than Helm applies
// it. Argo CD and similar tools render with helm template, which cannot read
// the live Secret, so every hard refresh or manifest-cache expiry mints new
// signing keys and encryption keys: issued tokens stop verifying, and data
// encrypted at rest can no longer be read. A platform-secrets the secrets
// generator manages is never re-rendered, so it raises nothing.
func rerendered(ctx context.Context, in Input) (*preflight.Result, error) {
	s, err := in.Clientset.CoreV1().Secrets(in.Namespace).Get(ctx, generator.Store, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading Secret %s: %w", generator.Store, err)
	}
	if generator.Owns(s) || s.Labels["app.kubernetes.io/managed-by"] != "Helm" {
		return nil, nil
	}
	// Charts 3.7 to 3.9 ran the generator into neuraltrust-generated and left
	// a platform-secrets rendered before them in place, unread: no render
	// writes it once a generator Secret exists that is newer than its last
	// write.
	if leftover, err := predatesGenerator(ctx, in, s); err != nil || leftover {
		return nil, err
	}
	tool := ""
	switch {
	case s.Annotations[argoTracking] != "":
		tool = "Argo CD"
	case in.Current == nil:
		tool = "a tool other than Helm, with no Helm release in the namespace"
	default:
		return nil, nil
	}
	fix := "Upgrade to a chart that runs the secrets generator (3.10 or later), which takes the live values over once and never renders them again. " +
		"`ntctl upgrade --secrets-generator` does the same for a release Helm applies."
	if _, err := in.Clientset.AppsV1().Deployments(in.Namespace).Get(ctx, "control-plane-app", metav1.GetOptions{}); apierrors.IsNotFound(err) {
		// No console here: a hybrid or dedicated data plane, where the
		// generator is opt-in.
		fix = "This is a data plane (hybrid or dedicated). Set global.secrets.generator.enabled: true, and keep it: the generator then takes the live values over once and never renders them again. " +
			"It runs in the control-plane app image, so a registry mirror must carry that image too."
	}
	return &preflight.Result{
		Code: "NT-DR-025", Check: "rotation", Severity: preflight.Fail,
		Message: fmt.Sprintf("%s is rendered by the chart and applied by %s, which renders without reading the cluster: each hard refresh generates new signing and encryption keys", generator.Store, tool),
		Detail: []string{
			"Tokens already issued with those keys stop verifying, and data encrypted at rest with them can no longer be read.",
		},
		Fix: fix + " Credentials issued before the last rotation have to be issued again; see the chart's SECRETS.md, \"Recovering an install whose credentials rotated\".",
	}, nil
}

// predatesGenerator reports whether a Secret the generator manages was created
// after s was last written: s is then a leftover no render touches any more.
func predatesGenerator(ctx context.Context, in Input, s *corev1.Secret) (bool, error) {
	list, err := in.Clientset.CoreV1().Secrets(in.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return false, fmt.Errorf("listing Secrets: %w", err)
	}
	written := lastWrite(s)
	for i := range list.Items {
		g := &list.Items[i]
		if g.Name != s.Name && generator.Owns(g) && g.CreationTimestamp.After(written) {
			return true, nil
		}
	}
	return false, nil
}

// lastWrite is when an object was last changed, from its managed fields, or
// its creation when it carries none.
func lastWrite(s *corev1.Secret) time.Time {
	t := s.CreationTimestamp.Time
	for _, f := range s.ManagedFields {
		if f.Time != nil && f.Time.After(t) {
			t = f.Time.Time
		}
	}
	return t
}

// releaseCheck reports the Helm release's own state.
func releaseCheck(in Input) preflight.Result {
	r := preflight.Result{Code: "NT-DR-001", Check: "release", Severity: preflight.OK}
	rel := in.Current
	if rel == nil {
		r.Severity = preflight.Warn
		r.Message = fmt.Sprintf("no release %q in namespace %q; only the namespace's workloads are checked", in.Release, in.Namespace)
		r.Fix = "Pass --namespace and --release for the install to check."
		return r
	}
	r.Message = fmt.Sprintf("release %s revision %d, chart %s, %s", rel.Name, rel.Version, rel.Chart.Metadata.Version, rel.Info.Status)
	switch rel.Info.Status {
	case rcommon.StatusDeployed:
	case rcommon.StatusFailed:
		r.Severity = preflight.Fail
		r.Detail = lines(rel.Info.Description, 8)
		r.Fix = "Fix the cause shown by the findings below, then run `ntctl upgrade` to apply the release again."
		if by, ok := conflicted(rel); ok {
			r.Message += fmt.Sprintf(" (the cluster refused fields %q owns)", by)
			r.Fix = conflictFix(by, in.Namespace)
		}
		if interrupted(rel) {
			r.Message += " (the last change was stopped before it finished)"
			r.Fix = "ntctl or Helm was stopped (Ctrl+C, a closed terminal, a cancelled CI job) while it applied or waited for this revision, so Helm marked it failed. " +
				"Run `ntctl upgrade` again to finish applying it. If an earlier revision worked and you would rather keep it, `ntctl rollback --namespace " + in.Namespace + "` returns to it."
		}
	case rcommon.StatusPendingInstall:
		r.Severity = preflight.Fail
		r.Message += " (an install was interrupted, or is still running)"
		r.Fix = "An install still running continues on its own once the cause in the findings below is fixed (a pre-install hook refused by admission, an image that does not pull). " +
			"If no install is running, fix that cause, then remove the release with `ntctl uninstall --namespace " + in.Namespace + "` and install again."
	case rcommon.StatusPendingUpgrade, rcommon.StatusPendingRollback:
		r.Severity = preflight.Fail
		r.Message += " (a change was interrupted, or is still running)"
		r.Fix = "If no upgrade or rollback is running, return to the last working revision with `ntctl rollback --namespace " + in.Namespace + "`, then upgrade again."
	default:
		r.Severity = preflight.Warn
	}
	r.Message += "; operational telemetry " + values.TelemetryState(rel.Config) + "; support telemetry " + values.SupportTelemetryState(rel.Config)
	return r
}

// conflictPattern finds the field manager a server-side apply conflicted
// with, as the API server words it.
var conflictPattern = regexp.MustCompile(`conflicts? with "([^"]+)"`)

// conflicted reports whether a failed revision failed because the API server
// refused to let one field manager take fields another owns, and names the
// owner.
func conflicted(rel *release.Release) (string, bool) {
	if rel == nil || rel.Info == nil || rel.Info.Status != rcommon.StatusFailed {
		return "", false
	}
	m := conflictPattern.FindStringSubmatch(rel.Info.Description)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// conflictFix explains a field-manager conflict. ntctl applies server-side
// as "ntctl", so the helm CLI (or a GitOps controller) cannot change what
// ntctl applied, nor ntctl what they did, without forcing it.
func conflictFix(owner, ns string) string {
	if owner == "ntctl" {
		return "Another tool, usually the helm CLI, applied this revision, and the cluster kept ntctl's fields: the objects it names were not changed. " +
			"Run `ntctl rollback --namespace " + ns + "` to clear the failed revision, and change this install with ntctl only. " +
			"To manage it with Helm instead, from then on, run `helm upgrade` once with `--server-side=true --force-conflicts`."
	}
	return fmt.Sprintf("The objects it names hold fields %q applied, and ntctl does not take them over silently. ", owner) +
		"Once that tool no longer manages this install, `ntctl upgrade --namespace " + ns + " --force-conflicts` takes them over; if it still does, change the install with that tool only. " +
		"A Secret kept by helm.sh/resource-policy: keep after an uninstall can instead be deleted before installing again."
}

// interrupted reports whether a failed revision failed because the client
// stopped: Helm records the cancelled context as its description. A wait that
// timed out ("context deadline exceeded") is not one: the findings explain it.
func interrupted(rel *release.Release) bool {
	return rel.Info != nil && rel.Info.Status == rcommon.StatusFailed && strings.Contains(rel.Info.Description, "context canceled")
}

// deployedChecks runs the preflight checks against the deployed manifest and
// its hooks, so a Secret or storage class that went missing after the install
// shows up.
func deployedChecks(ctx context.Context, in Input) ([]preflight.Result, error) {
	objs, err := manifest.Parse(in.Current.Manifest)
	if err != nil {
		return nil, fmt.Errorf("reading the deployed manifest: %w", err)
	}
	platform := ""
	if g, ok := in.Current.Config["global"].(map[string]any); ok {
		platform, _ = g["platform"].(string)
	}
	nsLabels, err := detect.NamespaceLabels(ctx, in.Clientset, in.Namespace)
	if err != nil {
		return nil, err
	}
	// Hooks count: the Secrets the secrets generator writes are known from
	// its hook's Role, so they are not taken for ones the operator creates.
	objs = append(objs, hooks(in.Current)...)
	rs, err := preflight.Run(ctx, preflight.Input{
		Mode: preflight.ForUpgrade, Release: in.Release, Namespace: in.Namespace, ReleaseExists: true,
		Cluster: in.Cluster, Needs: manifest.Analyse(objs), Platform: platform, NamespaceLabels: nsLabels,
		InlineAdminPassword: values.InlineAdminPassword(in.Current.Config),
		Secrets: func(ctx context.Context, name string) ([]string, bool, error) {
			return secrets.Keys(ctx, in.Clientset, in.Namespace, name)
		},
	})
	if err != nil {
		return nil, err
	}
	out := rs[:0]
	for _, r := range rs {
		// The release check above already covers this, and capacity compares
		// requests with free room as if nothing were running yet.
		if r.Check == "release" || r.Check == "capacity" {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// group collects pods that share a workload and a problem into one finding.
type group struct {
	r        preflight.Result
	workload string
	pods     []string
}

// currentRevision keeps the pods of each workload's current revision and
// counts, per workload, the pods of earlier ones. A rollout that never
// becomes ready leaves the previous revision's pods running, and their logs
// describe a configuration that is no longer applied: diagnosing them sends
// the operator after a cause already fixed. When the controllers cannot be
// read, every pod is kept.
func currentRevision(ctx context.Context, in Input, pods []corev1.Pod) (current []corev1.Pod, stale map[string]int) {
	stale = map[string]int{}
	// The newest ReplicaSet of each Deployment, by its revision annotation.
	newest := map[string]string{}
	revision := map[string]int{}
	byRS := map[string]string{}
	if list, err := in.Clientset.AppsV1().ReplicaSets(in.Namespace).List(ctx, metav1.ListOptions{}); err == nil {
		for _, rs := range list.Items {
			owner := ""
			for _, o := range rs.OwnerReferences {
				if o.Kind == "Deployment" {
					owner = o.Name
				}
			}
			if owner == "" {
				continue
			}
			byRS[rs.Name] = owner
			n, _ := strconv.Atoi(rs.Annotations["deployment.kubernetes.io/revision"])
			if _, seen := newest[owner]; !seen || n > revision[owner] {
				newest[owner], revision[owner] = rs.Name, n
			}
		}
	}
	update := map[string]string{}
	if list, err := in.Clientset.AppsV1().StatefulSets(in.Namespace).List(ctx, metav1.ListOptions{}); err == nil {
		for _, s := range list.Items {
			if s.Status.UpdateRevision != "" {
				update[s.Name] = s.Status.UpdateRevision
			}
		}
	}
	for _, p := range pods {
		old := false
		if len(p.OwnerReferences) > 0 {
			switch o := p.OwnerReferences[0]; o.Kind {
			case "ReplicaSet":
				if d, ok := byRS[o.Name]; ok && newest[d] != o.Name {
					old = true
				}
			case "StatefulSet":
				if u, ok := update[o.Name]; ok && p.Labels["controller-revision-hash"] != u {
					old = true
				}
			}
		}
		if old {
			stale[workloadOf(p)]++
			continue
		}
		current = append(current, p)
	}
	return current, stale
}

func podFindings(ctx context.Context, in Input, pods []corev1.Pod, stale map[string]int) []preflight.Result {
	gen := generator.Writes(hooks(in.Current))
	pulls := &pullFailures{}
	groups := map[string]*group{}
	var order []string
	// reported marks pod/container whose crash or readiness fix already
	// names a refused datastore login; loginSeen, workload/container already
	// given an NT-DR-027, so one workload's logs are read once.
	reported, loginSeen := map[string]bool{}, map[string]bool{}
	add := func(workload string, r preflight.Result, pod string) *group {
		k := r.Code + "/" + workload
		g, ok := groups[k]
		if !ok {
			g = &group{r: r, workload: workload}
			groups[k] = g
			order = append(order, k)
		}
		g.pods = append(g.pods, pod)
		return g
	}
	for _, p := range pods {
		w := workloadOf(p)
		initContainer := map[string]bool{}
		for _, ic := range p.Status.InitContainerStatuses {
			initContainer[ic.Name] = true
		}
		statuses := append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
		for _, c := range statuses {
			if c.State.Waiting != nil {
				switch reason := c.State.Waiting.Reason; reason {
				case "ImagePullBackOff", "ErrImagePull", "InvalidImageName":
					pulls.add(w, c.Image, reason, c.State.Waiting.Message, p)
				case "CreateContainerConfigError", "CreateContainerError":
					fix := "Create the Secret or ConfigMap named above in namespace " + in.Namespace + ", or fix the name in your values; the pod starts on its own once it exists."
					if name := missingSecret(c.State.Waiting.Message); name != "" && slices.Contains(gen, name) {
						fix = generatorFix(name)
					}
					add(w, preflight.Result{
						Code: "NT-DR-011", Check: "config", Severity: preflight.Fail,
						Message: fmt.Sprintf("%s cannot start container %s: %s", w, c.Name, c.State.Waiting.Message),
						Fix:     fix,
					}, p.Name)
				case "CrashLoopBackOff":
					// A container the kernel killed for its memory limit is
					// NT-DR-014's, below: one cause, one finding.
					if oomKilled(c) {
						break
					}
					g := add(w, preflight.Result{
						Code: "NT-DR-012", Check: "crashing", Severity: preflight.Fail,
						Message: fmt.Sprintf("%s container %s keeps crashing (restarts: %d)", w, c.Name, c.RestartCount),
						Fix:     "The last log lines are above. `ntctl support-bundle` collects the full logs for NeuralTrust support.",
					}, p.Name)
					if len(g.pods) == 1 {
						logs := lastLogs(ctx, in, p.Name, c.Name, true, in.LogLines)
						g.r.Detail = clipAll(logs)
						if wroteNothing(logs) {
							g.r.Detail = append(g.r.Detail, exitOf(c))
							g.r.Fix = fmt.Sprintf("The container wrote no log lines before it stopped; its exit is above. "+
								"`kubectl logs -n %s %s -c %s --previous` shows anything it wrote since; `ntctl support-bundle` collects the logs and events for NeuralTrust support.",
								in.Namespace, p.Name, c.Name)
						}
						if fix := knownCause(logs, env(p, c.Name), credsOf(p, c.Name), dedicated(in)); fix != "" {
							g.r.Fix = fix
						}
						if store, _, _ := datastoreLogin(logs, credsOf(p, c.Name)); store != "" {
							reported[p.Name+"/"+c.Name] = true
						}
					}
				}
			}
			var raw []string // the running container's recent log, when read
			if notReady(p, c, in.now()) {
				g := add(w, preflight.Result{
					Code: "NT-DR-015", Check: "readiness", Severity: preflight.Fail,
					Message: fmt.Sprintf("%s container %s runs but never becomes ready", w, c.Name),
					Fix:     readinessFix,
				}, p.Name)
				if len(g.pods) == 1 {
					events := filter(eventsFor(ctx, in, "Pod", p.Name), "Unhealthy: Readiness probe failed", "Unhealthy: Startup probe failed")
					raw = lastLogs(ctx, in, p.Name, c.Name, false, 200)
					g.r.Detail = append(events, notableLines(raw, int(in.LogLines))...)
					fix := knownCause(raw, env(p, c.Name), credsOf(p, c.Name), dedicated(in))
					if fix != "" {
						g.r.Fix = fix
					}
					// The readiness fix already names the refused login.
					if _, _, loginFix := datastoreLogin(raw, credsOf(p, c.Name)); loginFix != "" && loginFix == fix {
						reported[p.Name+"/"+c.Name] = true
					}
				}
			}
			if in.ReadRunningLogs && c.State.Running != nil && !initContainer[c.Name] && !reported[p.Name+"/"+c.Name] && !loginSeen[w+"/"+c.Name] {
				if raw == nil {
					raw = lastLogs(ctx, in, p.Name, c.Name, false, 200)
				}
				cr := credsOf(p, c.Name)
				if store, matched, fix := datastoreLogin(raw, cr); store != "" && !serves(p, c.Name, store) {
					loginSeen[w+"/"+c.Name] = true
					add(w, preflight.Result{
						Code: "NT-DR-027", Check: "datastore", Severity: preflight.Fail,
						Message: fmt.Sprintf("%s container %s cannot log in to %s", w, c.Name, store),
						Detail:  clipAll(lastN(matched, 3)),
						Fix:     fix,
					}, p.Name)
				}
			}
			if oomKilled(c) {
				add(w, preflight.Result{
					Code: "NT-DR-014", Check: "memory", Severity: preflight.Warn,
					Message: fmt.Sprintf("%s container %s was killed for exceeding its memory limit", w, c.Name),
					Fix:     "Raise that component's resources.limits.memory in your values, then `ntctl upgrade`.",
				}, p.Name)
			}
		}
		if p.Status.Phase == corev1.PodPending {
			for _, cond := range p.Status.Conditions {
				if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
					add(w, preflight.Result{
						Code: "NT-DR-013", Check: "schedule", Severity: preflight.Fail,
						Message: fmt.Sprintf("%s cannot be scheduled: %s", w, schedulerReason(cond.Message)),
						Fix:     "Add nodes or capacity, or check that the nodeSelector, tolerations and affinity in your values match your nodes.",
					}, p.Name)
				}
			}
		}
	}
	out := pulls.findings()
	for _, k := range order {
		g := groups[k]
		if n := len(g.pods); n > 1 {
			g.r.Message += fmt.Sprintf(" [%d pods]", n)
		}
		if n := stale[g.workload]; n > 0 {
			what := "pod"
			if n > 1 {
				what = "pods"
			}
			g.r.Detail = append([]string{fmt.Sprintf("from the current rollout; %d %s of earlier revisions still running, not diagnosed", n, what)}, g.r.Detail...)
		}
		out = append(out, g.r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

func resourceFindings(ctx context.Context, in Input) ([]preflight.Result, error) {
	var out []preflight.Result
	if r, err := leftovers(ctx, in); err != nil {
		return nil, err
	} else if r != nil {
		out = append(out, *r)
	}
	if r, err := rerendered(ctx, in); err != nil {
		return nil, err
	} else if r != nil {
		out = append(out, *r)
	}
	pvcs, err := in.Clientset.CoreV1().PersistentVolumeClaims(in.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing volumes: %w", err)
	}
	for _, c := range pvcs.Items {
		if c.Status.Phase != corev1.ClaimPending {
			continue
		}
		class := "the default StorageClass"
		if c.Spec.StorageClassName != nil && *c.Spec.StorageClassName != "" {
			class = "StorageClass " + *c.Spec.StorageClassName
		}
		out = append(out, preflight.Result{
			Code: "NT-DR-020", Check: "volumes", Severity: preflight.Fail,
			Message: fmt.Sprintf("volume %s is not bound (%s)", c.Name, class),
			Detail:  eventsFor(ctx, in, "PersistentVolumeClaim", c.Name),
			Fix:     "Check that the StorageClass exists and its provisioner is running; a WaitForFirstConsumer class binds only once the pod is scheduled.",
		})
	}
	jobs, err := in.Clientset.BatchV1().Jobs(in.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing jobs: %w", err)
	}
	for _, j := range jobs.Items {
		if failed(j) {
			out = append(out, preflight.Result{
				Code: "NT-DR-021", Check: "jobs", Severity: preflight.Fail,
				Message: fmt.Sprintf("job %s failed (%d attempts)", j.Name, j.Status.Failed),
				Detail:  jobLogs(ctx, in, j.Name),
				Fix:     "Fix the cause in the log lines above, then `ntctl upgrade` runs it again.",
			})
		}
	}
	ings, err := in.Clientset.NetworkingV1().Ingresses(in.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing ingresses: %w", err)
	}
	var pending []string
	for _, i := range ings.Items {
		if len(i.Status.LoadBalancer.Ingress) == 0 {
			pending = append(pending, i.Name)
		}
	}
	if len(pending) > 0 {
		out = append(out, preflight.Result{
			Code: "NT-DR-022", Check: "ingress", Severity: preflight.Warn,
			Message: fmt.Sprintf("%d of %d ingresses have no address yet: %s", len(pending), len(ings.Items), strings.Join(pending, ", ")),
			Fix:     "An ingress gets its address from the ingress controller's load balancer. Check the controller is installed and its Service of type LoadBalancer got an address.",
		})
	}
	if in.Dynamic != nil {
		routes, err := gatewayapi.ListRoutes(ctx, in.Dynamic, in.Namespace)
		if err != nil {
			return nil, err
		}
		var detail, names []string
		for _, r := range routes {
			problems := r.Problems()
			for _, p := range problems {
				detail = append(detail, r.Name+": "+p)
			}
			if len(problems) > 0 {
				names = append(names, r.Name)
			}
		}
		if len(names) > 0 {
			out = append(out, preflight.Result{
				Code: "NT-DR-023", Check: "ingress", Severity: preflight.Warn,
				Message: fmt.Sprintf("%d of %d HTTPRoutes are not accepted by their Gateway: %s", len(names), len(routes), strings.Join(names, ", ")),
				Detail:  detail,
				Fix:     "The Gateway controller's reason is shown above. Check the parent Gateway exists, its listener admits this namespace, and the backend Services exist.",
			})
		}
		ocp, err := openshift.ListRoutes(ctx, in.Dynamic, in.Namespace)
		if err != nil {
			return nil, err
		}
		detail, names = nil, nil
		for _, r := range ocp {
			if !r.Admitted {
				names = append(names, r.Name)
				detail = append(detail, r.Name+" ("+r.Host+"): "+r.Reason)
			}
		}
		if len(names) > 0 {
			out = append(out, preflight.Result{
				Code: "NT-DR-026", Check: "ingress", Severity: preflight.Warn,
				Message: fmt.Sprintf("%d of %d OpenShift Routes are not admitted by a router: %s", len(names), len(ocp), strings.Join(names, ", ")),
				Detail:  detail,
				Fix:     "The router's reason is shown above. HostAlreadyClaimed means another Route, often in another namespace, owns the host: pick another --domain or remove that Route. A Route no router reported on needs a router whose namespace and route selectors admit this namespace.",
			})
		}
	}
	return out, nil
}

func failed(j batchv1.Job) bool {
	for _, c := range j.Status.Conditions {
		if c.Type == batchv1.JobFailed && c.Status == corev1.ConditionTrue {
			return true
		}
		if c.Type == batchv1.JobComplete && c.Status == corev1.ConditionTrue {
			return false
		}
	}
	return false
}

// pullFailures groups image pulls that fail for the same cause, so one
// registry problem is one finding however many workloads it stops.
type pullFailures struct {
	causes []string
	by     map[string]*pullCause
}

type pullCause struct {
	fix   string
	lines []string
	seen  map[string]bool
	wl    map[string]bool
}

func (f *pullFailures) add(workload, image, reason, msg string, p corev1.Pod) {
	cause, fix := pullCauseOf(reason, msg, p)
	if f.by == nil {
		f.by = map[string]*pullCause{}
	}
	c, ok := f.by[cause]
	if !ok {
		c = &pullCause{fix: fix, seen: map[string]bool{}, wl: map[string]bool{}}
		f.by[cause] = c
		f.causes = append(f.causes, cause)
	}
	c.wl[workload] = true
	if line := workload + ": " + image; !c.seen[line] {
		c.seen[line] = true
		c.lines = append(c.lines, line)
	}
}

func (f *pullFailures) findings() []preflight.Result {
	var out []preflight.Result
	for _, cause := range f.causes {
		c := f.by[cause]
		what := fmt.Sprintf("%d workloads cannot pull their images", len(c.wl))
		if len(c.wl) == 1 {
			what = "1 workload cannot pull its image"
		}
		sort.Strings(c.lines)
		out = append(out, preflight.Result{
			Code: "NT-DR-010", Check: "images", Severity: preflight.Fail,
			Message: what + ": " + cause, Detail: c.lines, Fix: c.fix,
		})
	}
	return out
}

// pullCauseOf reads the kubelet's message for why a pull fails, and the fix.
func pullCauseOf(reason, msg string, p corev1.Pod) (string, string) {
	m := strings.ToLower(msg)
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(m, s) {
				return true
			}
		}
		return false
	}
	switch {
	case reason == "InvalidImageName":
		return "the image name is invalid", "Fix the image repository or tag in your values, or global.imageRegistry."
	case has("401", "403", "unauthorized", "denied", "failed to authorize", "authentication required", "forbidden"):
		return "the registry refused the credentials", pullFix(p)
	case has("not found", "manifest unknown", "notfound"):
		return "the image or tag is not in that registry", "If you mirror the images, copy this chart version's images under the same tags; otherwise check the image overrides in your values."
	case has("no such host", "i/o timeout", "connection refused", "dial tcp", "tls handshake", "network is unreachable"):
		return "the nodes cannot reach the registry", "Allow the nodes egress to the registry (firewall, proxy, DNS), or mirror the images to a registry they can reach and set global.imageRegistry."
	}
	return "the pull fails (" + firstLine(msg) + ")", pullFix(p)
}

// pullFix names the pull Secrets the pod uses, which is where an image pull
// usually fails.
func pullFix(p corev1.Pod) string {
	var names []string
	for _, s := range p.Spec.ImagePullSecrets {
		names = append(names, s.Name)
	}
	if len(names) == 0 {
		return "The pod has no pull Secret, so the nodes' own identity must be allowed to pull from this registry. If the images are mirrored, check they are there under the same tag."
	}
	return "Check that pull Secret " + strings.Join(names, ", ") + " holds a valid key for this registry (`ntctl install --registry-key` creates it), or that the image is mirrored under the same tag."
}

// lastLogs returns the last n lines a container wrote, whole and not yet
// redacted, for the caller to read and clip: the previous instance's for a
// container that crashed, else the running one's.
func lastLogs(ctx context.Context, in Input, pod, container string, previous bool, n int64) []string {
	req := in.Clientset.CoreV1().Pods(in.Namespace).GetLogs(pod, &corev1.PodLogOptions{Container: container, Previous: previous, TailLines: &n})
	rc, err := req.Stream(ctx)
	if err != nil {
		return []string{"(no logs: " + err.Error() + ")"}
	}
	defer rc.Close() //nolint:errcheck // read-only stream
	var lines []string
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}

// oomKilled reports whether the container's last instance was killed for
// exceeding its memory limit.
func oomKilled(c corev1.ContainerStatus) bool {
	t := c.LastTerminationState.Terminated
	return t != nil && t.Reason == "OOMKilled"
}

// storePorts are the ports a datastore container listens on.
var storePorts = map[string]int32{"PostgreSQL": 5432, "Redis": 6379}

// serves reports whether a container is the datastore itself: its log names
// the logins it refuses ("FATAL: password authentication failed for user …"),
// which are its clients' failures, already reported on them.
func serves(p corev1.Pod, container, store string) bool {
	for _, c := range p.Spec.Containers {
		if c.Name != container {
			continue
		}
		for _, port := range c.Ports {
			if port.ContainerPort == storePorts[store] {
				return true
			}
		}
	}
	return false
}

// wroteNothing reports whether a container's log, as lastLogs returns it,
// has no line it wrote: empty, blank, or only lastLogs' own "(no logs: …)".
func wroteNothing(lines []string) bool {
	for _, l := range lines {
		if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "(no logs:") {
			return false
		}
	}
	return true
}

// exitOf describes how a container's last instance ended.
func exitOf(c corev1.ContainerStatus) string {
	t := c.LastTerminationState.Terminated
	if t == nil {
		return "last exit: not reported"
	}
	s := fmt.Sprintf("last exit: code %d", t.ExitCode)
	if t.Reason != "" {
		s += " (" + t.Reason + ")"
	}
	if t.Signal != 0 {
		s += fmt.Sprintf(", signal %d", t.Signal)
	}
	return s
}

// lastN returns the last n of lines.
func lastN(lines []string, n int) []string {
	if len(lines) > n {
		return lines[len(lines)-n:]
	}
	return lines
}

// clipAll clips every line, as anything printed must be.
func clipAll(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = clip(l, 300)
	}
	return out
}

func jobLogs(ctx context.Context, in Input, job string) []string {
	pods, err := in.Clientset.CoreV1().Pods(in.Namespace).List(ctx, metav1.ListOptions{LabelSelector: "job-name=" + job})
	if err != nil || len(pods.Items) == 0 {
		return nil
	}
	p := pods.Items[len(pods.Items)-1]
	if len(p.Spec.Containers) == 0 {
		return nil
	}
	n := in.LogLines
	rc, err := in.Clientset.CoreV1().Pods(in.Namespace).GetLogs(p.Name, &corev1.PodLogOptions{Container: p.Spec.Containers[0].Name, TailLines: &n}).Stream(ctx)
	if err != nil {
		return nil
	}
	defer rc.Close() //nolint:errcheck // read-only stream
	var lines []string
	sc := bufio.NewScanner(rc)
	for sc.Scan() {
		lines = append(lines, clip(sc.Text(), 300))
	}
	return lines
}

func eventsFor(ctx context.Context, in Input, kind, name string) []string {
	evs, err := in.Clientset.CoreV1().Events(in.Namespace).List(ctx, metav1.ListOptions{
		FieldSelector: "involvedObject.kind=" + kind + ",involvedObject.name=" + name,
	})
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range evs.Items {
		// Matched here too: not every client applies the field selector.
		if e.Type == corev1.EventTypeWarning && e.InvolvedObject.Kind == kind && e.InvolvedObject.Name == name {
			out = append(out, clip(e.Reason+": "+e.Message, 300))
		}
	}
	if len(out) > 3 {
		out = out[len(out)-3:]
	}
	return out
}

// workloadOf names the Deployment, StatefulSet, DaemonSet or Job a pod
// belongs to.
func workloadOf(p corev1.Pod) string {
	if len(p.OwnerReferences) == 0 {
		return p.Name
	}
	o := p.OwnerReferences[0]
	if i := strings.LastIndex(o.Name, "-"); o.Kind == "ReplicaSet" && i > 0 {
		return o.Name[:i]
	}
	return o.Name
}

// schedulerReason keeps the cause from a scheduler message such as
// "0/3 nodes are available: 3 Insufficient memory. preemption: ...".
func schedulerReason(msg string) string {
	msg = strings.TrimSpace(msg)
	if _, rest, ok := strings.Cut(msg, "nodes are available: "); ok {
		msg = rest
	}
	if cause, _, ok := strings.Cut(msg, ". "); ok {
		msg = cause
	}
	return strings.TrimSuffix(msg, ".")
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return clip(s, 300)
}

// clip redacts a line, then shortens it to about n bytes by eliding its
// middle. Redacting first means a secret cut in half is still recognised.
// The end is kept because wrapped Go errors put the cause last ("failed to
// build X: … : malformed jwt"); the start, because it says what failed.
func clip(s string, n int) string {
	s = redact.Text(s)
	if len(s) <= n {
		return s
	}
	head := n / 3
	for head > 0 && !utf8.RuneStart(s[head]) {
		head--
	}
	tail := len(s) - (n - head)
	for tail < len(s) && !utf8.RuneStart(s[tail]) {
		tail++
	}
	return s[:head] + " … " + s[tail:]
}

// lines splits text into at most n non-empty lines.
func lines(s string, n int) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, clip(l, 300))
		}
	}
	if len(out) > n {
		out = append(out[:n], fmt.Sprintf("(%d more lines)", len(out)-n))
	}
	return out
}
