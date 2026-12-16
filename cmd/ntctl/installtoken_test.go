package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/NeuralTrust/ntctl/internal/api"
	"github.com/NeuralTrust/ntctl/internal/apptest"
	"github.com/NeuralTrust/ntctl/internal/config"
	"github.com/NeuralTrust/ntctl/internal/secrets"
	"github.com/NeuralTrust/ntctl/internal/values"
)

func TestInstallTokenFlags(t *testing.T) {
	t.Setenv("NT_INSTALL_TOKEN", "")
	if tok, err := installTokenFlags("", "", ""); tok != nil || err != nil {
		t.Fatalf("no token: %v, %v", tok, err)
	}
	if _, err := installTokenFlags("", "us", ""); err == nil {
		t.Fatal("--region without a token was accepted")
	}
	if _, err := installTokenFlags("abc", "", ""); err == nil || !strings.Contains(err.Error(), "nti_") {
		t.Fatalf("a token without the prefix: %v", err)
	}
	if _, err := installTokenFlags("nti_x", "mars", ""); err == nil {
		t.Fatal("an unknown region was accepted")
	}

	tok, err := installTokenFlags(" nti_x ", "", "")
	if err != nil || tok.token != "nti_x" || tok.region != config.DefaultRegion || tok.regionSet || tok.appURL != config.Regions[config.DefaultRegion] {
		t.Fatalf("defaults: %+v, %v", tok, err)
	}
	tok, err = installTokenFlags("nti_x", "", config.Regions["us"]+"/")
	if err != nil || tok.region != "us" || tok.regionSet {
		t.Fatalf("the region follows the URL of a region's console: %+v, %v", tok, err)
	}
	tok, err = installTokenFlags("nti_x", "US", "https://app.dev.example.com")
	if err != nil || tok.region != "us" || !tok.regionSet || tok.appURL != "https://app.dev.example.com" {
		t.Fatalf("--region with --app-url: %+v, %v", tok, err)
	}

	t.Setenv("NT_INSTALL_TOKEN", "nti_env")
	if tok, err := installTokenFlags("", "", ""); err != nil || tok.token != "nti_env" {
		t.Fatalf("from the environment: %+v, %v", tok, err)
	}
	if tok, err := installTokenFlags("nti_flag", "", ""); err != nil || tok.token != "nti_flag" {
		t.Fatalf("the flag wins over the environment: %+v, %v", tok, err)
	}
}

// tokenConsole is a fake console with one install token for products.
func tokenConsole(t *testing.T, products ...api.Product) (*apptest.Server, *installToken) {
	t.Helper()
	srv := apptest.New()
	t.Cleanup(srv.Close)
	srv.AddInstallToken("nti_test", products...)
	return srv, &installToken{token: "nti_test", appURL: srv.URL, region: "eu"}
}

func needFor(products ...string) map[api.Product][]secrets.Spec {
	need := map[api.Product][]secrets.Spec{}
	for _, s := range secrets.TokenSpecs(products) {
		need[api.Product(s.Product)] = append(need[api.Product(s.Product)], s)
	}
	return need
}

func TestRedeemPlanFillsTheSecrets(t *testing.T) {
	srv, tok := tokenConsole(t, api.TrustGate, api.TrustGuard)
	plan := tok.plan(needFor("trustgate", "trustguard"))
	var out bytes.Buffer
	if d := plan.expectedControlPlane(); d != "" {
		t.Errorf("a loopback console implies no control plane, got %q", d)
	}
	plan.describe(&out)
	if !strings.Contains(out.String(), "TrustGate and TrustGuard from the install token") || srv.Redeems() != 0 {
		t.Fatalf("describe redeemed or said:\n%s", out.String())
	}
	list, err := plan.issue(context.Background(), &out, "nt")
	if err != nil {
		t.Fatal(err)
	}
	issued := srv.Issued()
	want := map[string]string{
		values.TrustGateConfigSync:  issued[0].Config.ConfigSyncToken,
		values.TrustGateEnrolment:   issued[0].Config.EnrolmentToken,
		values.TrustGuardConfigSync: issued[1].Config.ConfigSyncToken,
		values.TrustGuardEnrolment:  issued[1].Config.EnrolmentToken,
	}
	if len(list) != len(want) {
		t.Fatalf("%d Secrets, want %d", len(list), len(want))
	}
	for _, s := range list {
		for _, v := range s.Data {
			if string(v) != want[s.Name] {
				t.Errorf("Secret %s holds %q, want the issued token", s.Name, v)
			}
		}
	}
	if d, err := plan.issuedControlPlane(); err != nil || d != "neuraltrust.ai" {
		t.Errorf("issued for %q, %v", d, err)
	}
	if plan.issuedRegion() != "eu" || plan.leftOut() != nil {
		t.Errorf("region %q, left out %v", plan.issuedRegion(), plan.leftOut())
	}
	plan.finalize(context.Background(), &out, map[string]any{"global": map[string]any{"domain": "x.example.com"}})
	if !strings.Contains(out.String(), "Set the endpoint of private TrustGate \"headless-trustgate\" to https://gateway.x.example.com in the console") {
		t.Errorf("finalize said:\n%s", out.String())
	}
	if strings.Contains(out.String(), "CANARY") {
		t.Fatalf("a token was printed:\n%s", out.String())
	}
	if srv.Redeems() != 1 {
		t.Fatalf("%d redemptions, want 1", srv.Redeems())
	}
}

func TestRedeemPlanNarrowsToTheToken(t *testing.T) {
	_, tok := tokenConsole(t, api.TrustGate)
	plan := tok.plan(needFor("trustgate", "trustguard"))
	var out bytes.Buffer
	plan.describe(&out)
	if !strings.Contains(out.String(), "left out") {
		t.Errorf("describe does not say a product may be left out:\n%s", out.String())
	}
	list, err := plan.issue(context.Background(), &out, "nt")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != values.TrustGateConfigSync {
		t.Fatalf("Secrets = %v", list)
	}
	if got := plan.leftOut(); len(got) != 1 || got[0] != "trustguard" {
		t.Fatalf("left out %v, want trustguard", got)
	}
}

func TestRedeemPlanRefusesWhatTheTokenLacks(t *testing.T) {
	_, tok := tokenConsole(t, api.TrustGate)
	tok.explicit = true
	_, err := tok.plan(needFor("trustgate", "trustguard")).issue(context.Background(), &bytes.Buffer{}, "nt")
	if err == nil || !strings.Contains(err.Error(), "covers TrustGate but not TrustGuard") || !strings.Contains(err.Error(), "--products trustgate") {
		t.Fatalf("chosen products the token lacks: %v", err)
	}

	_, tok = tokenConsole(t, api.TrustGuard)
	_, err = tok.plan(needFor("trustgate")).issue(context.Background(), &bytes.Buffer{}, "nt")
	if err == nil || !strings.Contains(err.Error(), "no credentials for TrustGate") {
		t.Fatalf("a token for none of the products: %v", err)
	}
}

func TestRedeemPlanWithNothingToRedeem(t *testing.T) {
	srv, tok := tokenConsole(t, api.TrustGate)
	plan := tok.plan(needFor())
	var out bytes.Buffer
	plan.describe(&out)
	list, err := plan.issue(context.Background(), &out, "nt")
	if err != nil || list != nil || srv.Redeems() != 0 {
		t.Fatalf("Secrets %v, err %v, %d redemptions; want none", list, err, srv.Redeems())
	}
	if !strings.Contains(out.String(), "not redeemed") {
		t.Errorf("describe said:\n%s", out.String())
	}
	plan.finalize(context.Background(), &out, nil)
}

func TestRedeemPlanIgnoresProductsNotNeeded(t *testing.T) {
	_, tok := tokenConsole(t, api.TrustGate, api.TrustGuard)
	var out bytes.Buffer
	list, err := tok.plan(needFor("trustgate")).issue(context.Background(), &out, "nt")
	if err != nil || len(list) != 2 {
		t.Fatalf("Secrets %v, %v", list, err)
	}
	if !strings.Contains(out.String(), "also covers TrustGuard") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestSettleRegion(t *testing.T) {
	srv, tok := tokenConsole(t, api.TrustGate)
	srv.Region = "us"
	plan := tok.plan(needFor("trustgate"))
	if _, err := plan.issue(context.Background(), &bytes.Buffer{}, "nt"); err != nil {
		t.Fatal(err)
	}
	vals := map[string]any{"global": map[string]any{"saasRegion": "eu"}}

	rv, err := settleRegion(plan, tok, nil, vals)
	if err != nil || values.Get(rv, "global", "saasRegion") != "us" {
		t.Fatalf("an assumed region follows the token's: %v, %v", rv, err)
	}
	tok.regionSet = true
	if _, err := settleRegion(plan, tok, nil, vals); err == nil || !strings.Contains(err.Error(), "region us") {
		t.Fatalf("a named region that differs: %v", err)
	}
	tok.regionSet = false
	if _, err := settleRegion(plan, tok, vals, vals); err == nil {
		t.Fatal("a region the values set that differs was accepted")
	}
	same := map[string]any{"global": map[string]any{"saasRegion": "US"}}
	if rv, err := settleRegion(plan, tok, same, same); rv != nil || err != nil {
		t.Fatalf("the same region: %v, %v", rv, err)
	}
	if rv, err := settleRegion(&consolePlan{}, nil, nil, vals); rv != nil || err != nil {
		t.Fatalf("a console plan reports no region: %v, %v", rv, err)
	}
}
