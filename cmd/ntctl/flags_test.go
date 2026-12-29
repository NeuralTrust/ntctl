package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	release "helm.sh/helm/v4/pkg/release/v1"

	"github.com/NeuralTrust/ntctl/internal/prompt"
	"github.com/NeuralTrust/ntctl/internal/secrets"
	"github.com/NeuralTrust/ntctl/internal/values"
)

func TestEffectiveValuesPrecedence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "v.yaml")
	if err := os.WriteFile(file, []byte("global:\n  platform: gcp\n  domain: from-file.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := opts{valueFiles: stringList{file}, domain: "from-flag.example.com"}
	vals, err := o.effectiveValues(values.Inputs{Platform: "aws", Domain: "default.example.com", Products: values.Products})
	if err != nil {
		t.Fatal(err)
	}
	if got := values.Get(vals, "global", "platform"); got != "gcp" {
		t.Errorf("platform = %v: a file must beat the detected default", got)
	}
	if got := values.Get(vals, "global", "domain"); got != "from-flag.example.com" {
		t.Errorf("domain = %v: an explicit flag must beat the file", got)
	}
	if got := values.Get(vals, "global", "products", "trustguard"); got != true {
		t.Errorf("products default missing: %v", values.Get(vals, "global", "products"))
	}
}

func TestProductList(t *testing.T) {
	o := opts{products: "TrustGate, dataPlane"}
	got, err := o.productList()
	if err != nil || len(got) != 2 || got[0] != "trustgate" || got[1] != "dataPlane" {
		t.Fatalf("productList = %v, %v", got, err)
	}
	if _, err := (&opts{products: "agentgateway"}).productList(); err == nil {
		t.Error("accepted an unknown product")
	}
}

func TestManagedSecretsFollowProducts(t *testing.T) {
	vals := values.Generate(values.Inputs{Products: []string{"trustguard", "dataPlane"}})
	got := managedSecrets(vals)
	if _, ok := got[values.TrustGateConfigSync]; ok {
		t.Error("TrustGate Secret planned for a TrustGuard-only install")
	}
	if _, ok := got[values.TrustGuardEnrolment]; !ok || !referenced(vals, values.TrustGuardEnrolment) {
		t.Error("TrustGuard enrolment Secret not planned")
	}
}

// TestDedicatedTakesNoNeuralTrustToken: a dedicated plane's config sync reads
// the Secret its controller names, so ntctl plans only the pull secret, even
// with products on and support telemetry pointed at ntctl's Secret.
func TestDedicatedTakesNoNeuralTrustToken(t *testing.T) {
	vals := map[string]any{"global": map[string]any{
		"deploymentMode": "dedicated",
		"products":       map[string]any{"trustgate": true, "trustguard": false},
		"observability":  map[string]any{"supportTelemetry": map[string]any{"enabled": true, "enrolment": map[string]any{"existingSecret": values.SupportTelemetrySecret}}},
	}}
	got := managedSecrets(vals)
	if len(got) != 1 || got[secrets.PullSecret] == nil {
		t.Errorf("managedSecrets = %v, want only the pull secret", got)
	}
}

func TestOperationalTelemetryFlag(t *testing.T) {
	cases := []struct {
		args []string
		want any // nil: the values leave the choice to the chart or the release
	}{
		{nil, nil},
		{[]string{"--operational-telemetry=true"}, true},
		{[]string{"--operational-telemetry=false"}, false},
		{[]string{"--operational-telemetry"}, true},
	}
	for _, c := range cases {
		var o opts
		if err := parse(newFlags("upgrade", "", io.Discard, &o, true), c.args); err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		vals, err := o.effectiveValues(values.Inputs{})
		if err != nil {
			t.Fatal(err)
		}
		if got := values.Get(vals, "global", "observability", "operationalTelemetry"); got != c.want {
			t.Errorf("%v: operationalTelemetry = %v, want %v", c.args, got, c.want)
		}
	}
	var o opts
	if err := parse(newFlags("install", "", io.Discard, &o, true), []string{"--operational-telemetry=maybe"}); err == nil {
		t.Error("accepted --operational-telemetry=maybe")
	}
}

func TestInstallRecordsOperationalTelemetry(t *testing.T) {
	file := filepath.Join(t.TempDir(), "v.yaml")
	if err := os.WriteFile(file, []byte("global:\n  observability:\n    operationalTelemetry: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	on, off := true, false
	cases := []struct {
		name string
		o    opts
		want bool
	}{
		{"unset is off", opts{}, false},
		{"flag on", opts{telemetry: optionalBool{v: &on}}, true},
		{"flag off", opts{telemetry: optionalBool{v: &off}}, false},
		{"file beats the default", opts{valueFiles: stringList{file}}, true},
		{"flag beats the file", opts{valueFiles: stringList{file}, telemetry: optionalBool{v: &off}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vals, err := c.o.effectiveValues(installDefaults("aws"))
			if err != nil {
				t.Fatal(err)
			}
			saved := filepath.Join(t.TempDir(), "neuraltrust-values.yaml")
			if err := values.Save(saved, vals); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(saved)
			if err != nil {
				t.Fatal(err)
			}
			want := "operationalTelemetry: " + strconv.FormatBool(c.want)
			if !strings.Contains(string(b), want) {
				t.Errorf("saved values do not record %q:\n%s", want, b)
			}
		})
	}
}

// data-plane-api is opt-in: an install records it off unless --data-plane-api
// turns it on, in any mode, and the flag beats the files as --set would.
func TestDataPlaneAPIFlag(t *testing.T) {
	for _, mode := range []string{"hybrid", "external", "saas"} {
		vals, err := (&opts{mode: mode}).effectiveValues(installDefaults("aws"))
		if err != nil {
			t.Fatal(err)
		}
		if got := values.Get(vals, "global", "products", "dataPlane"); got != false {
			t.Errorf("%s: install default dataPlane = %v, want false", mode, got)
		}
		on := true
		o := opts{mode: mode}
		o.dataPlane.v = &on
		if vals, err = o.effectiveValues(installDefaults("aws")); err != nil {
			t.Fatal(err)
		}
		if got := values.Get(vals, "global", "products", "dataPlane"); got != true {
			t.Errorf("%s: --data-plane-api did not turn dataPlane on: %v", mode, got)
		}
		if got := values.Get(vals, "global", "products", "trustguard"); got != true {
			t.Errorf("%s: --data-plane-api changed the other products: %v", mode, values.Get(vals, "global", "products"))
		}
	}
}

// pipeWith returns the read end of a pipe that holds content: like standard
// input, it can be read only once.
func pipeWith(t *testing.T, content string) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	if _, err := w.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestPipedValuesReachTheUpgrade: an upgrade needs the -f values both to plan
// the change and to build what it applies. Piped values can be read only once
// and must still reach both.
func TestPipedValuesReachTheUpgrade(t *testing.T) {
	const piped = "global:\n  firewall:\n    deploy: false\n  products:\n    trustguard: true\n"
	for name, file := range map[string]func(*testing.T) string{
		"standard input": func(t *testing.T) string {
			old := os.Stdin
			t.Cleanup(func() { os.Stdin = old })
			os.Stdin = pipeWith(t, piped)
			return "-"
		},
		"pipe named as a file": func(t *testing.T) string {
			return fmt.Sprintf("/dev/fd/%d", pipeWith(t, piped).Fd())
		},
	} {
		t.Run(name, func(t *testing.T) {
			o := opts{valueFiles: stringList{file(t)}}
			rel := &release.Release{Config: releaseValues("external", nil), Chart: &chartv2.Chart{Metadata: &chartv2.Metadata{Version: "4.15.0"}}}
			// Scripted is interactive, so the telemetry question reads the
			// values too; its answer is the default, no.
			if _, err := o.planChange(context.Background(), prompt.Scripted(strings.NewReader("\n"), io.Discard), io.Discard, rel, "", tokenOrigin{}, false, true); err != nil {
				t.Fatal(err)
			}
			vals, err := o.effectiveValues(values.Inputs{})
			if err != nil {
				t.Fatal(err)
			}
			if got := values.Get(vals, "global", "firewall", "deploy"); got != false {
				t.Errorf("global.firewall.deploy = %v, want the piped false", got)
			}
			if got := values.Get(vals, "global", "products", "trustguard"); got != true {
				t.Errorf("global.products.trustguard = %v, want the piped true", got)
			}
		})
	}
}

// TestFileValuesAreCopied: flags layered onto the -f values must not change
// what the next caller gets.
func TestFileValuesAreCopied(t *testing.T) {
	file := filepath.Join(t.TempDir(), "v.yaml")
	if err := os.WriteFile(file, []byte("global:\n  domain: from-file.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := opts{valueFiles: stringList{file}, domain: "from-flag.example.com"}
	if _, err := o.effectiveValues(values.Inputs{}); err != nil {
		t.Fatal(err)
	}
	files, err := o.fileValues()
	if err != nil {
		t.Fatal(err)
	}
	if got := values.Get(files, "global", "domain"); got != "from-file.example.com" {
		t.Errorf("the -f values became %v after a flag was layered on them", got)
	}
}

// A -f file that chooses the products gets the token references of those
// products, as --products does: the chart refuses a hybrid install without
// them. Secrets the file names itself are kept.
func TestInstallRefsFollowProductsInFiles(t *testing.T) {
	file := filepath.Join(t.TempDir(), "values.yaml")
	body := "global:\n  products: {trustgate: true, trustguard: false}\nagentgateway:\n  configSync:\n    existingSecret: {name: mine}\n"
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, products := range []string{"", "trustgate"} {
		o := opts{valueFiles: stringList{file}, products: products, domain: "nt.example.com"}
		vals, err := o.effectiveValues(installDefaults("kubernetes"))
		if err != nil {
			t.Fatal(err)
		}
		if got := values.Get(vals, "agentgateway", "configSync", "existingSecret", "name"); got != "mine" {
			t.Errorf("--products %q: config-sync Secret = %v, want the file's", products, got)
		}
		if got := values.Get(vals, "agentgateway", "dataagent", "enrolment", "existingSecret", "name"); got != values.TrustGateEnrolment {
			t.Errorf("--products %q: enrolment Secret = %v", products, got)
		}
		if got := values.Get(vals, "trustguard", "configSync"); got != nil {
			t.Errorf("--products %q: TrustGuard is off but has %v", products, got)
		}
	}
}
