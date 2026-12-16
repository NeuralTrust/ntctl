package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/NeuralTrust/ntctl/internal/api"
	"github.com/NeuralTrust/ntctl/internal/apptest"
)

func TestRedeemInstallToken(t *testing.T) {
	srv := apptest.New()
	defer srv.Close()
	srv.AddInstallToken("nti_both", api.TrustGate, api.TrustGuard)
	ctx := context.Background()

	got, err := api.RedeemInstallToken(ctx, http.DefaultClient, srv.URL+"/", "nti_both")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Instances) != 2 || got.Instances[0].Product != api.TrustGate || got.Instances[1].Product != api.TrustGuard {
		t.Fatalf("instances = %v", got.Instances)
	}
	if got.Region != "eu" || got.ConfigSyncEndpoint != "agentgateway-configsync.neuraltrust.ai:443" || got.DataBridgeAddr != "databridge.neuraltrust.ai:443" {
		t.Fatalf("redeemed = %+v", got)
	}
	if got.Instances[0].ConfigSyncToken != srv.Issued()[0].Config.ConfigSyncToken {
		t.Fatal("the config-sync token is not the issued one")
	}
	for _, s := range []string{fmt.Sprint(got), fmt.Sprintf("%v %+v %#v", *got, got.Instances, got.Instances[0])} {
		if strings.Contains(s, "CANARY") {
			t.Fatalf("formatting printed a token: %s", s)
		}
	}

	// A token is used once.
	_, err = api.RedeemInstallToken(ctx, http.DefaultClient, srv.URL, "nti_both")
	if want := "already used"; err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "mint a new one in the console") {
		t.Fatalf("second redemption: %v; want %q", err, want)
	}
}

func TestRedeemInstallTokenErrors(t *testing.T) {
	srv := apptest.New()
	defer srv.Close()
	srv.AddInstallToken("nti_expired", api.TrustGate)
	srv.ExpireInstallToken("nti_expired")
	srv.AddInstallToken("nti_revoked", api.TrustGate)
	srv.RevokeInstallToken("nti_revoked")
	srv.AddInstallToken("nti_ok", api.TrustGate)

	for _, c := range []struct {
		name, token string
		failure     int
		status      int
		want        []string
	}{
		{"malformed", "bad", 0, http.StatusBadRequest, []string{"malformed", "nti_"}},
		{"unknown", "nti_nope", 0, http.StatusNotFound, []string{"does not know this install token", "--region us", srv.URL}},
		{"expired", "nti_expired", 0, http.StatusGone, []string{"expired", "mint a new one in the console"}},
		{"revoked", "nti_revoked", 0, http.StatusGone, []string{"revoked", "mint a new one in the console"}},
		{"rate limited", "nti_ok", http.StatusTooManyRequests, http.StatusTooManyRequests, []string{"Try again in 42 seconds", "not used"}},
		{"unavailable", "nti_ok", http.StatusServiceUnavailable, http.StatusServiceUnavailable, []string{"did not use the token", "again shortly"}},
		{"forbidden", "nti_ok", http.StatusForbidden, http.StatusForbidden, []string{"can no longer issue credentials", "ADMIN on TrustGate is required"}},
		{"refused", "nti_ok", http.StatusUnprocessableEntity, http.StatusUnprocessableEntity, []string{"can no longer issue credentials", "cannot be installed"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv.Update(func(s *apptest.Server) { s.RedeemFailure = c.failure })
			_, err := api.RedeemInstallToken(context.Background(), http.DefaultClient, srv.URL, c.token)
			var re *api.RedeemError
			if !errors.As(err, &re) || re.Status != c.status {
				t.Fatalf("err = %v; want status %d", err, c.status)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("%q lacks %q", err, w)
				}
			}
		})
	}
	// The refusals above spent nothing: the token still redeems.
	srv.Update(func(s *apptest.Server) { s.RedeemFailure = 0 })
	if _, err := api.RedeemInstallToken(context.Background(), http.DefaultClient, srv.URL, "nti_ok"); err != nil {
		t.Fatal(err)
	}
}
