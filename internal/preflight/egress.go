package preflight

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/NeuralTrust/ntctl/internal/probe"
)

// EgressCode is the in-cluster egress check's code.
const EgressCode = "NT-PF-013"

// egressFix says what to do for each step an endpoint failed at.
var egressFix = map[string]string{
	probe.StepDNS:       "The cluster's DNS does not resolve these names. Let it resolve them (forward the public zone, or a private zone that points at the control plane's private endpoints), or pin them with global.hostAliases.",
	probe.StepTCP:       "Pods cannot open a connection to these addresses. Allow egress from the cluster's nodes or pods to them on their port (firewall, NetworkPolicy, security group, NAT); behind an HTTP proxy, set global.proxy.enabled and global.proxy.httpsProxy.",
	probe.StepTLS:       "The connection opens but its certificate is refused. Not trusted (often a TLS-inspecting proxy or firewall): give the chart its CA bundle in a Secret (key ca.crt) named by global.controlPlane.caSecretName or global.customCaCert, or exempt these hosts from inspection. Valid for other names: the name resolves, or global.hostAliases points it, to the wrong address.",
	probe.StepProxy:     "The proxy in global.proxy cannot be reached or refuses the tunnel. Check global.proxy.httpsProxy, and allow these hosts and their port on the proxy; hosts that must bypass it go in global.proxy.noProxy.",
	probe.StepProxyAuth: "The proxy wants credentials. Put them in global.proxy.httpsProxy as http://user:password@host:port, or let the cluster through the proxy without them.",
}

var stepOrder = []string{probe.StepProxyAuth, probe.StepProxy, probe.StepDNS, probe.StepTCP, probe.StepTLS}

// Egress turns the in-cluster probe's outcome into a check result. A probe
// that could not run is a warning: it says nothing about the network. An
// endpoint the pod cannot reach fails, with the fix for the step it stopped at.
// One of support, the endpoints only support telemetry uses, is a warning: the
// platform runs without it.
func Egress(rs []probe.Result, support []string, err error) Result {
	r := Result{Code: EgressCode, Check: "egress"}
	if err != nil {
		r.Severity = Warn
		r.Message = "egress from inside the cluster was not checked: " + err.Error()
		r.Fix = egressNotRun(err)
		return r
	}
	var ok []string
	failed := map[string]bool{}
	r.Severity = OK
	for _, p := range rs {
		if p.OK() {
			ok = append(ok, p.Addr)
			continue
		}
		failed[p.Step] = true
		line := fmt.Sprintf("%s: %s: %s", p.Addr, p.Step, p.Error)
		if p.Proxy != "" && !strings.Contains(p.Error, p.Proxy) {
			line += " (through " + p.Proxy + ")"
		}
		if slices.Contains(support, p.Addr) {
			line += " (support telemetry only)"
			if r.Severity == OK {
				r.Severity = Warn
			}
		} else {
			r.Severity = Fail
		}
		r.Detail = append(r.Detail, line)
	}
	if len(failed) == 0 {
		r.Message = "pods reach what the release dials outside the cluster: " + strings.Join(ok, ", ")
		return r
	}
	r.Message = fmt.Sprintf("pods cannot reach %d of the %s the release dials outside the cluster", len(r.Detail), plural(len(rs), "endpoint"))
	if r.Severity == Warn {
		r.Message += "; only support telemetry uses them, and NeuralTrust receives none until they are reachable"
	}
	var fixes []string
	for _, s := range stepOrder {
		if failed[s] {
			fixes = append(fixes, egressFix[s])
		}
	}
	r.Fix = strings.Join(fixes, " ")
	return r
}

// egressNotRun is the fix when the probe pod could not run, which says
// nothing about the network.
func egressNotRun(err error) string {
	if errors.Is(err, probe.ErrNoImage) {
		return "Mirror ntctl's image to global.imageRegistry as ntctl:v<version>, or pass --egress-probe-image with an image the cluster can pull; --egress-probe=false skips the check."
	}
	return "The check runs one short-lived pod in the namespace; it needs permission to create pods and read their logs, and a node it may schedule on. --egress-probe=false skips it."
}
