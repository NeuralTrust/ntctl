package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// InstallTokenPrefix starts every install token the console mints.
const InstallTokenPrefix = "nti_"

// RedeemedInstance is one instance's credentials from a redeemed install
// token.
type RedeemedInstance struct {
	Product         Product `json:"product"`
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	ConfigSyncToken string  `json:"configSyncToken"`
	EnrolmentToken  string  `json:"enrolmentToken"`
}

// String keeps the tokens out of any formatted output.
func (i RedeemedInstance) String() string {
	return fmt.Sprintf("RedeemedInstance{%s %s %q, tokens redacted}", i.Product, i.ID, i.Name)
}

// GoString keeps the tokens out of %#v.
func (i RedeemedInstance) GoString() string { return i.String() }

// RedeemedInstall is what the console hands out, once, for an install token:
// the control plane the credentials are valid at and, per instance the token
// names, its credentials.
type RedeemedInstall struct {
	TenantID string `json:"tenantId"`
	// Region is the console's region, eu or us; "" when it does not say.
	Region             string             `json:"region"`
	ConfigSyncEndpoint string             `json:"configSyncGrpcEndpoint"`
	DataBridgeAddr     string             `json:"databridgeAddr"`
	Instances          []RedeemedInstance `json:"instances"`
}

// String keeps the tokens out of any formatted output.
func (r RedeemedInstall) String() string {
	return fmt.Sprintf("RedeemedInstall{tenant %s, %d instances, tokens redacted}", r.TenantID, len(r.Instances))
}

// GoString keeps the tokens out of %#v.
func (r RedeemedInstall) GoString() string { return r.String() }

// RedeemError is the console's refusal of an install token.
type RedeemError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	// Console is the console's URL; RetryAfter the seconds it asked to wait.
	Console    string `json:"-"`
	RetryAfter string `json:"-"`
}

func (e *RedeemError) Error() string {
	mint := "mint a new one in the console"
	msg := strings.TrimSpace(e.Message)
	switch {
	case e.Status == http.StatusBadRequest:
		return "the console refused the install token as malformed; copy the whole " + InstallTokenPrefix + "… token the console showed"
	case e.Status == http.StatusNotFound && e.Code == "not_found" && strings.Contains(msg, "install token"):
		return fmt.Sprintf("the console at %s does not know this install token. If it was minted in another region's console, pass --region us (or --app-url for another console); otherwise %s", e.Console, mint)
	case e.Status == http.StatusConflict, e.Status == http.StatusGone:
		if msg == "" {
			msg = "this install token was already used, has expired or was revoked"
		}
		if !strings.Contains(msg, "mint a new one") {
			msg += "; " + mint
		}
		return msg
	case e.Status == http.StatusTooManyRequests:
		wait := "a minute"
		if e.RetryAfter != "" {
			wait = e.RetryAfter + " seconds"
		}
		return "too many install-token attempts from this address; the token was not used. Try again in " + wait
	case e.Status == http.StatusServiceUnavailable:
		return "the console could not issue the credentials and did not use the token; run the install again shortly"
	case e.Status == http.StatusForbidden, e.Status == http.StatusNotFound, e.Status == http.StatusUnprocessableEntity:
		if msg == "" {
			msg = e.Code
		}
		return "the console can no longer issue credentials for this install token (" + msg + "); ask an admin of the organization to " + mint
	}
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("the console answered %d: %s", e.Status, msg)
}

// RedeemInstallToken exchanges an install token for its instances'
// credentials, at the console at appURL. The token is the credential: the
// request carries no login. It is sent once, never retried, since a token
// can be used once.
func RedeemInstallToken(ctx context.Context, hc *http.Client, appURL, token string) (*RedeemedInstall, error) {
	appURL = strings.TrimSuffix(appURL, "/")
	payload, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, appURL+"/api/cli/v1/install-tokens/redeem", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reaching the console: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body
	body := io.LimitReader(resp.Body, 1<<20)
	if resp.StatusCode >= 300 {
		e := &RedeemError{Status: resp.StatusCode, Console: appURL, RetryAfter: resp.Header.Get("Retry-After")}
		_ = json.NewDecoder(body).Decode(e) // the status alone still makes a useful error
		return nil, e
	}
	var out RedeemedInstall
	if err := json.NewDecoder(body).Decode(&out); err != nil {
		return nil, fmt.Errorf("reading the console's answer: %w", err)
	}
	if len(out.Instances) == 0 {
		return nil, errors.New("the console redeemed the install token but returned no instance")
	}
	for _, i := range out.Instances {
		if i.ConfigSyncToken == "" || i.EnrolmentToken == "" {
			return nil, fmt.Errorf("the console returned incomplete credentials for %s %s", i.Product.Name(), i.ID)
		}
	}
	return &out, nil
}
