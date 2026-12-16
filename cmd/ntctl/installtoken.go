package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/NeuralTrust/ntctl/internal/api"
	"github.com/NeuralTrust/ntctl/internal/config"
	"github.com/NeuralTrust/ntctl/internal/secrets"
	"github.com/NeuralTrust/ntctl/internal/values"
)

// installToken is a console install token given to install: single-use
// credentials for one private instance per product, redeemed only once the
// operator confirms, so a run that stops before then never spends it.
type installToken struct {
	token, appURL string
	// region is the NeuralTrust region of the console; regionSet says it
	// was named (--region) rather than assumed.
	region    string
	regionSet bool
	// explicit says the products were chosen (--products, -f or the
	// release), so the token must cover every one; otherwise the install
	// keeps only those it covers.
	explicit bool
}

// installTokenFlags reads --install-token, --region and --app-url. It
// returns nil when no token is given, refusing the two others then.
func installTokenFlags(token, region, appURL string) (*installToken, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("NT_INSTALL_TOKEN"))
	}
	if token == "" {
		if region != "" || appURL != "" {
			return nil, errors.New("--region and --app-url name the console of an --install-token; signed in, the console is the one `ntctl login` chose")
		}
		return nil, nil
	}
	if !strings.HasPrefix(token, api.InstallTokenPrefix) {
		return nil, fmt.Errorf("the install token must start with %s; copy the whole token the console showed", api.InstallTokenPrefix)
	}
	t := &installToken{token: token, appURL: strings.TrimSuffix(strings.TrimSpace(appURL), "/"), region: strings.ToLower(strings.TrimSpace(region))}
	t.regionSet = t.region != ""
	if !t.regionSet {
		t.region = config.DefaultRegion
		for r, u := range config.Regions {
			if u == t.appURL {
				t.region = r
			}
		}
	}
	u, err := config.AppURL(t.region)
	if err != nil {
		return nil, err
	}
	if t.appURL == "" {
		t.appURL = u
	}
	return t, nil
}

// plan is the redeemPlan for the products in need.
func (t *installToken) plan(need map[api.Product][]secrets.Spec) *redeemPlan {
	return &redeemPlan{t: t, need: need}
}

// redeemPlan takes the tokens of the products in need from an install token.
type redeemPlan struct {
	t    *installToken
	need map[api.Product][]secrets.Spec
	// got is what the console issued; nil until issue.
	got  *api.RedeemedInstall
	left []string
}

func (r *redeemPlan) expectedControlPlane() string {
	d, _ := values.ControlPlaneFromConsole(r.t.appURL)
	return d
}

func (r *redeemPlan) describe(out io.Writer) {
	var names []string
	for _, p := range []api.Product{api.TrustGate, api.TrustGuard} {
		if len(r.need[p]) > 0 {
			names = append(names, p.Name())
		}
	}
	if len(names) == 0 {
		fmt.Fprintln(out, "  Tokens:     already in place; the install token is not redeemed")
		return
	}
	fmt.Fprintf(out, "  Tokens:     %s from the install token, redeemed at %s once you confirm\n", strings.Join(names, " and "), r.t.appURL)
	if !r.t.explicit && len(names) > 1 {
		fmt.Fprintln(out, "              (a product the token does not cover is left out of the install)")
	}
}

func (r *redeemPlan) issue(ctx context.Context, out io.Writer, ns string) ([]*corev1.Secret, error) {
	var wanted []api.Product
	for _, p := range []api.Product{api.TrustGate, api.TrustGuard} {
		if len(r.need[p]) > 0 {
			wanted = append(wanted, p)
		}
	}
	if len(wanted) == 0 {
		return nil, nil
	}
	got, err := api.RedeemInstallToken(ctx, httpClient, r.t.appURL, r.t.token)
	if err != nil {
		return nil, fmt.Errorf("redeeming the install token: %w\nNothing was installed", err)
	}
	r.got = got
	issued := map[api.Product]api.RedeemedInstance{}
	for _, i := range got.Instances {
		issued[i.Product] = i
	}
	var covered, missing []string
	for _, p := range wanted {
		if _, ok := issued[p]; ok {
			covered = append(covered, p.Name())
		} else {
			missing = append(missing, p.Name())
		}
	}
	switch {
	case len(covered) == 0:
		return nil, fmt.Errorf("the install token issued no credentials for %s, which this install needs. Nothing was installed, and the token is used now: mint one for %s in the console", strings.Join(missing, " or "), strings.Join(missing, " and "))
	case len(missing) > 0 && r.t.explicit:
		return nil, fmt.Errorf("the install token covers %s but not %s, which this install was asked for. Nothing was installed, and the token is used now: mint one that covers both in the console, or install only %s with a new token and --products %s",
			strings.Join(covered, " and "), strings.Join(missing, " and "), strings.Join(covered, " and "), strings.ToLower(strings.Join(covered, ",")))
	}
	for _, m := range missing {
		r.left = append(r.left, strings.ToLower(m))
	}
	var list []*corev1.Secret
	for _, p := range wanted {
		i, ok := issued[p]
		if !ok {
			continue
		}
		fmt.Fprintf(out, "Redeemed the install token for private %s %q (%s)\n", p.Name(), i.Name, i.ID)
		for _, spec := range r.need[p] {
			v := i.ConfigSyncToken
			if spec.Key == values.EnrolmentKey {
				v = i.EnrolmentToken
			}
			list = append(list, secrets.Token(ns, spec, v))
		}
	}
	for p := range issued {
		if len(r.need[p]) == 0 && (p == api.TrustGate || p == api.TrustGuard) {
			fmt.Fprintf(out, "The install token also covers %s, which this install does not take tokens for; they are not used.\n", p.Name())
		}
	}
	return list, nil
}

func (r *redeemPlan) issuedControlPlane() (string, error) {
	if r.got == nil {
		return "", nil
	}
	if d, ok := values.ControlPlaneFromAddr(r.got.ConfigSyncEndpoint); ok {
		return d, nil
	}
	d, _ := values.ControlPlaneFromAddr(r.got.DataBridgeAddr)
	return d, nil
}

func (r *redeemPlan) issuedRegion() string {
	if r.got == nil {
		return ""
	}
	return strings.ToLower(r.got.Region)
}

func (r *redeemPlan) leftOut() []string { return r.left }

// finalize says where to record the endpoints: without a sign-in, ntctl
// cannot record them in the console itself.
func (r *redeemPlan) finalize(_ context.Context, out io.Writer, vals map[string]any) {
	if r.got == nil {
		return
	}
	for _, i := range r.got.Instances {
		if len(r.need[i.Product]) == 0 {
			continue
		}
		if ep := endpoint(vals, i.Product); ep != "" {
			fmt.Fprintf(out, "Set the endpoint of private %s %q to %s in the console.\n", i.Product.Name(), i.Name, ep)
		}
	}
}

// settleRegion compares the region the tokens were issued in with the one the
// install runs for, global.saasRegion in vals. An assumed region follows the
// token's, and the returned values say so; a named one that differs is an
// error: the data plane would reach another region than its tokens'.
func settleRegion(src tokenSource, t *installToken, files, vals map[string]any) (map[string]any, error) {
	got := src.issuedRegion()
	have, _ := values.Get(vals, "global", "saasRegion").(string)
	if got == "" || strings.EqualFold(got, have) {
		return nil, nil
	}
	pinned := values.Get(files, "global", "saasRegion") != nil || (t != nil && t.regionSet)
	if pinned {
		return nil, fmt.Errorf("the install token was issued by the console of region %s, but this install is for region %s (global.saasRegion). Nothing was installed, and the token is used now: mint a new one in the console of %s, or pass --region %s with a new token from the console of %s", got, have, have, got, got)
	}
	return map[string]any{"global": map[string]any{"saasRegion": got}}, nil
}
