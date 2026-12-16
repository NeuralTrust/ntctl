package apptest

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/NeuralTrust/ntctl/internal/api"
)

// installToken is a minted install token: the instances it issues
// credentials for, one per product, and what became of it.
type installToken struct {
	org      string
	products []api.Product
	used     time.Time
	expired  bool
	revoked  bool
}

// AddInstallToken mints an install token for the chosen organization that
// issues credentials for a new private instance of each product.
func (s *Server) AddInstallToken(token string, products ...api.Product) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token] = &installToken{org: s.Chosen, products: products}
}

// ExpireInstallToken lets an install token lapse.
func (s *Server) ExpireInstallToken(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token].expired = true
}

// RevokeInstallToken revokes an install token.
func (s *Server) RevokeInstallToken(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token].revoked = true
}

// Redeems counts the redemption attempts, refused ones included.
func (s *Server) Redeems() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.redeems
}

// redeem answers as the console's POST /api/cli/v1/install-tokens/redeem.
func (s *Server) redeem(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.redeems++
	if r.Header.Get("Authorization") != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "invalid", "message": "the install token is the credential; send no bearer"})
		return
	}
	switch s.RedeemFailure {
	case 0:
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", "42")
		writeJSON(w, s.RedeemFailure, map[string]string{"code": "slow_down", "message": "too many attempts; try again shortly"})
		return
	case http.StatusServiceUnavailable:
		writeJSON(w, s.RedeemFailure, map[string]string{"code": "unavailable", "message": "the platform could not issue the credentials; try again shortly"})
		return
	case http.StatusForbidden:
		writeJSON(w, s.RedeemFailure, map[string]string{"code": "forbidden", "message": "ADMIN on TrustGate is required"})
		return
	default:
		writeJSON(w, s.RedeemFailure, map[string]string{"code": "failed", "message": "the instance cannot be installed"})
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body) // an empty token is refused below
	token := strings.TrimSpace(body.Token)
	if !strings.HasPrefix(token, api.InstallTokenPrefix) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "invalid", "message": "token is required"})
		return
	}
	t, ok := s.tokens[token]
	switch {
	case !ok:
		writeJSON(w, http.StatusNotFound, map[string]string{"code": "not_found", "message": "unknown install token"})
		return
	case !t.used.IsZero():
		writeJSON(w, http.StatusConflict, map[string]string{"code": "already_used",
			"message": "this install token was already used " + t.used.Format(time.RFC3339) + " from 192.0.2.10; mint a new one in the console"})
		return
	case t.expired:
		writeJSON(w, http.StatusGone, map[string]string{"code": "expired", "message": "this install token has expired; mint a new one in the console"})
		return
	case t.revoked:
		writeJSON(w, http.StatusGone, map[string]string{"code": "revoked", "message": "this install token was revoked; mint a new one in the console"})
		return
	}
	t.used = time.Now().UTC()
	out := api.RedeemedInstall{
		TenantID:           t.org,
		Region:             s.Region,
		ConfigSyncEndpoint: "agentgateway-configsync." + s.ControlPlane + ":443",
		DataBridgeAddr:     "databridge." + s.ControlPlane + ":443",
	}
	for _, p := range t.products {
		in := api.Instance{ID: s.id("inst"), Name: "headless-" + string(p), Region: s.Region, CreatedAt: time.Now().UTC()}
		k := kind(p) + "/" + t.org
		s.instances[k] = append(s.instances[k], in)
		ri := api.RedeemedInstance{Product: p, ID: in.ID, Name: in.Name, ConfigSyncToken: s.next("configsync"), EnrolmentToken: s.next("enrolment")}
		s.issued = append(s.issued, Issued{Product: string(p), Org: t.org, ID: in.ID, Config: api.InstallConfig{
			TenantID: t.org, ConfigSyncToken: ri.ConfigSyncToken, EnrolmentToken: ri.EnrolmentToken,
			ConfigSyncEndpoint: out.ConfigSyncEndpoint, DataBridgeAddr: out.DataBridgeAddr,
		}})
		out.Instances = append(out.Instances, ri)
	}
	writeJSON(w, http.StatusOK, out)
}
