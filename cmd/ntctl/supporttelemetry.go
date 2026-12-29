package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/NeuralTrust/ntctl/internal/chart"
	"github.com/NeuralTrust/ntctl/internal/prompt"
	"github.com/NeuralTrust/ntctl/internal/secrets"
	"github.com/NeuralTrust/ntctl/internal/values"
)

// supportTokenEnv holds the support telemetry enrolment token NeuralTrust
// issues for an organization.
const supportTokenEnv = "NT_SUPPORT_TELEMETRY_TOKEN" // #nosec G101 -- an environment variable name, not a credential

// supportTelemetryUse says what support telemetry sends, who sends it and
// where, for an external or saas install.
const supportTelemetryUse = `TrustGate and TrustGuard health metrics only (request rate, errors,
latency, uptime). Never prompts, responses, tool payloads, traces, logs or user identifiers.
The watchdog pod sends them to NeuralTrust support over outbound TCP 443, to
databridge.* and telemetry.* of the region you choose (neuraltrust.ai or us.neuraltrust.ai),
with an enrolment token NeuralTrust support issues for your organization.
What is sent: https://docs.neuraltrust.ai/neuraltrust/deployment/support-telemetry`

// supportChart refuses --support-telemetry=true on a chart that does not know
// the key: Helm would ignore it, and nothing would be sent.
func supportChart(ch *chart.Loaded, flag *bool) error {
	if flag == nil || !*flag || values.SupportTelemetryAvailable(ch.Defaults()) {
		return nil
	}
	return fmt.Errorf("chart %s has no support telemetry (global.observability.supportTelemetry), so --support-telemetry=true would send nothing; pick a newer chart with --version", ch.Version)
}

// supportPlan is what an install or upgrade applies for support telemetry:
// values to layer over the others, and the enrolment Secret to create. Either
// may be nil.
type supportPlan struct {
	vals   map[string]any
	secret *corev1.Secret
}

// settleSupportTelemetry decides support telemetry for an install or upgrade
// whose values are base: the release's, under the -f files and flags. The flag
// wins. Otherwise only an install (ask) of an external or saas release that
// records no choice asks, with No as the default, and records the answer;
// without a terminal that is No. Every other case keeps what base records, so
// an upgrade without the flag changes nothing and never turns it on.
//
// Turned on in external or saas, it settles the region (the flag, base, the
// signed-in console's region, else asked) and the enrolment token: kept when
// base names one or the Secret ntctl uses exists, else from
// NT_SUPPORT_TELEMETRY_TOKEN or asked with input hidden, and stored in that
// Secret. A hybrid install needs neither: its DataAgent sends it. With
// placeholders (--secrets-mode print, a dry run) the token is left out.
func (o *opts) settleSupportTelemetry(ctx context.Context, in *prompt.Prompter, out io.Writer, cs kubernetes.Interface, ch *chart.Loaded, base map[string]any, ask bool, regionHint string, replace, placeholders bool) (supportPlan, error) {
	if err := supportChart(ch, o.support.v); err != nil {
		return supportPlan{}, err
	}
	mode := values.DeploymentMode(base)
	var on bool
	switch _, recorded := values.SupportTelemetry(base); {
	case o.support.v != nil:
		on = *o.support.v
	case ask && !recorded && mode != "hybrid" && values.SupportTelemetryAvailable(ch.Defaults()):
		if in.Interactive {
			fmt.Fprintf(out, "Support telemetry: %s\nChange it later with `ntctl upgrade --support-telemetry=true --version <installed version>` (or =false).\n", supportTelemetryUse)
		}
		var err error
		if on, err = in.YesNo("Send support telemetry to NeuralTrust?", false); err != nil {
			return supportPlan{}, err
		}
	default:
		return supportPlan{}, nil
	}
	if !on || mode == "hybrid" {
		return supportPlan{vals: values.SupportTelemetryValues(base, on, "")}, nil
	}
	region, err := o.supportTelemetryRegion(in, base, regionHint)
	if err != nil {
		return supportPlan{}, err
	}
	p := supportPlan{vals: values.SupportTelemetryValues(base, true, region)}
	if enabled, _ := values.Get(base, "watchdog", "enabled").(bool); !enabled {
		fmt.Fprintln(out, "  Support telemetry is sent by the watchdog, so the watchdog is turned on (watchdog.enabled: true).")
	}
	if values.SupportTelemetryEnrolment(base) {
		return p, nil
	}
	p.secret, err = supportSecret(ctx, in, out, cs, o.kube.Namespace, replace, placeholders)
	return p, err
}

// supportFlag completes --support-telemetry for a command that only renders or
// checks an install or upgrade whose values are base: the values the real
// command would write, and the enrolment Secret it would create, by key. Both
// are nil without the flag, and once settleSupportTelemetry has run they add
// nothing.
func (o *opts) supportFlag(base map[string]any) (vals map[string]any, creates map[string][]string) {
	on := o.support.v
	if on == nil {
		return nil, nil
	}
	if *on && values.DeploymentMode(base) != "hybrid" && !values.SupportTelemetryEnrolment(base) {
		creates = map[string][]string{values.SupportTelemetrySecret: {values.EnrolmentKey}}
	}
	return values.SupportTelemetryValues(base, *on, strings.ToLower(strings.TrimSpace(o.supportRegion))), creates
}

// supportTelemetryRegion settles where an external or saas install sends
// support telemetry. There is no default: metrics sent to the wrong region
// would leave the customer's chosen jurisdiction.
func (o *opts) supportTelemetryRegion(in *prompt.Prompter, base map[string]any, hint string) (string, error) {
	region := strings.ToLower(strings.TrimSpace(o.supportRegion))
	if region == "" {
		region = values.SupportTelemetryRegion(base)
	}
	if region == "" {
		region = strings.ToLower(strings.TrimSpace(hint))
	}
	if region == "" {
		r, err := in.Text("NeuralTrust region for support telemetry, eu or us", "")
		if err != nil {
			return "", fmt.Errorf("support telemetry needs the NeuralTrust region to send to: pass --support-telemetry-region eu or us: %w", err)
		}
		region = strings.ToLower(strings.TrimSpace(r))
	}
	if !values.ValidRegion(region) {
		return "", fmt.Errorf("the support telemetry region must be %s, not %q", strings.Join(values.SupportTelemetryRegions, " or "), region)
	}
	return region, nil
}

// supportSecret returns the Secret holding the support telemetry enrolment
// token, or nil when the one already in the namespace is kept.
func supportSecret(ctx context.Context, in *prompt.Prompter, out io.Writer, cs kubernetes.Interface, ns string, replace, placeholders bool) (*corev1.Secret, error) {
	token := strings.TrimSpace(os.Getenv(supportTokenEnv))
	if token == "" {
		if keep, err := exists(ctx, cs, ns, values.SupportTelemetrySecret, replace); err != nil {
			return nil, err
		} else if keep {
			fmt.Fprintf(out, "  Keeping the existing Secret %s for the support telemetry enrolment token; --replace-secrets with %s takes a new one.\n", values.SupportTelemetrySecret, supportTokenEnv)
			return nil, nil
		}
	}
	if placeholders {
		return secrets.Opaque(ns, values.SupportTelemetrySecret, map[string]string{values.EnrolmentKey: ""}), nil
	}
	if token == "" {
		var err error
		if token, err = in.Secret("Support telemetry enrolment token (from NeuralTrust support)"); err != nil {
			return nil, fmt.Errorf("support telemetry needs the enrolment token NeuralTrust support issues for your organization: set %s: %w", supportTokenEnv, err)
		}
	}
	if err := checkEnrolmentToken(token); err != nil {
		return nil, err
	}
	return secrets.Opaque(ns, values.SupportTelemetrySecret, map[string]string{values.EnrolmentKey: strings.TrimSpace(token)}), nil
}

// checkEnrolmentToken catches a truncated or wrong paste before anything
// changes in the cluster. Whether NeuralTrust accepts the token is only known
// when the watchdog exchanges it. Errors never include the token.
func checkEnrolmentToken(token string) error {
	if n := len(strings.Split(strings.TrimSpace(token), ".")); n != 3 {
		return fmt.Errorf("the support telemetry enrolment token has %d dot-separated parts, not the 3 of a JWT (was it pasted whole?)", n)
	}
	return nil
}

// appendSecret appends s to list unless it is nil.
func appendSecret(list []*corev1.Secret, s *corev1.Secret) []*corev1.Secret {
	if s == nil {
		return list
	}
	return append(list, s)
}
