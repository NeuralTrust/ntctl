package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/NeuralTrust/ntctl/internal/api"
	"github.com/NeuralTrust/ntctl/internal/detect"
	"github.com/NeuralTrust/ntctl/internal/gatewayapi"
	"github.com/NeuralTrust/ntctl/internal/manifest"
	"github.com/NeuralTrust/ntctl/internal/prompt"
	"github.com/NeuralTrust/ntctl/internal/secrets"
	"github.com/NeuralTrust/ntctl/internal/setup"
	"github.com/NeuralTrust/ntctl/internal/values"
)

func TestAskInteractive(t *testing.T) {
	// mode (Enter = hybrid), domain, platform (Enter = detected), products
	// (Enter = all), operational telemetry (Enter = no),
	// images: own registry, address, username/password,
	// PostgreSQL: own + connection string, Redis: in the cluster.
	script := strings.Join([]string{
		"",
		"platform.example.com",
		"",
		"",
		"",
		"2",
		"registry.example.com/neuraltrust",
		"1",
		"robot",
		"token",
		"2",
		"postgres://nt:pw@db.example.com:5432/nt",
		"1",
	}, "\n") + "\n"
	var out bytes.Buffer
	in := prompt.Scripted(strings.NewReader(script), &out)
	o := opts{}
	o.kube.Namespace = "neuraltrust"
	cluster := &detect.Cluster{Platform: "aws"}

	a, err := ask(context.Background(), in, &out, fake.NewSimpleClientset(), cluster, &o, installFlags{}, map[string]any{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if o.domain != "platform.example.com" || o.platform != "aws" || o.products != "trustgate,trustguard" || o.mode != "" {
		t.Errorf("domain=%q platform=%q products=%q", o.domain, o.platform, o.products)
	}
	if a.Images.Registry != "registry.example.com/neuraltrust" || a.Images.Username != "robot" || a.Images.Password != "token" {
		t.Errorf("images = %+v", a.Images)
	}
	if a.Postgres == nil || a.Postgres.Host != "db.example.com" {
		t.Errorf("postgres = %+v", a.Postgres)
	}
	if a.Redis != nil {
		t.Errorf("redis should stay in the cluster: %+v", a.Redis)
	}
	if o.telemetry.v == nil || *o.telemetry.v {
		t.Errorf("operational telemetry = %v, want an explicit off from the default answer", o.telemetry.String())
	}
	if strings.Contains(out.String(), "pw@") || strings.Contains(out.String(), "token\n") {
		t.Errorf("a credential was echoed:\n%s", out.String())
	}
}

func TestAskSkipsWhatFilesSet(t *testing.T) {
	files := map[string]any{"global": map[string]any{
		"deploymentMode": "hybrid", "domain": "f.example.com", "platform": "gcp", "products": map[string]any{"trustguard": true},
		"imageRegistry": "mirror.example.com", "postgresql": map[string]any{"deploy": true}, "redis": map[string]any{"deploy": true},
		"observability": map[string]any{"operationalTelemetry": false},
	}}
	var out bytes.Buffer
	// No input at all: any question would fail on EOF.
	in := prompt.Scripted(strings.NewReader(""), &out)
	o := opts{}
	a, err := ask(context.Background(), in, &out, fake.NewSimpleClientset(), &detect.Cluster{Platform: "gcp"}, &o, installFlags{}, files)
	if err != nil {
		t.Fatalf("asked a question the files answer: %v\n%s", err, out.String())
	}
	if len(a.Values()) != 0 {
		t.Errorf("answers added values on top of the files: %v", a.Values())
	}
}

// An empty key file, as a failed download leaves, is named rather than
// reported later as a missing pull Secret.
func TestAskRefusesAnEmptyRegistryKey(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key.json")
	if err := os.WriteFile(key, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	in := prompt.New(context.Background(), strings.NewReader(""), &out, false)
	o := opts{domain: "d.example.com"}
	_, err := ask(context.Background(), in, &out, fake.NewClientset(), &detect.Cluster{Platform: "aws"}, &o, installFlags{registryKey: key}, map[string]any{})
	if err == nil || !strings.Contains(err.Error(), key+" is empty") {
		t.Fatalf("err = %v, want one naming the empty file", err)
	}
}

func TestAskFromEnvironment(t *testing.T) {
	t.Setenv("NT_POSTGRES_URL", "postgres://nt:pw@db.example.com/nt")
	t.Setenv("NT_REDIS_URL", "rediss://:pw@cache.example.com:6380")
	var out bytes.Buffer
	in := prompt.New(context.Background(), strings.NewReader(""), &out, false)
	o := opts{domain: "d.example.com"}
	a, err := ask(context.Background(), in, &out, fake.NewSimpleClientset(), &detect.Cluster{Platform: "aws"}, &o,
		installFlags{imageRegistry: "123.dkr.ecr.eu-west-1.amazonaws.com/nt", nodeIdentity: true}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if a.Postgres == nil || a.Redis == nil || !a.Redis.TLS || !a.Images.NodeIdentity {
		t.Fatalf("answers from env = %+v", a)
	}
	if values.Get(a.Values(), "global", "imagePullSecrets") == nil {
		t.Error("node identity should set imagePullSecrets: [none]")
	}
}

func stgCluster() *detect.Cluster {
	return &detect.Cluster{Platform: "azure", GatewayAPI: true, GatewaysRead: true, Gateways: []gatewayapi.Gateway{{
		Namespace: "gateway-system", Name: "shared", Class: "kgateway",
		Addresses: []gatewayapi.Address{{Type: "IPAddress", Value: "192.0.2.10"}},
	}}}
}

func TestAskOffersGateway(t *testing.T) {
	// No IngressClass: Enter takes the Gateway.
	files := map[string]any{"global": map[string]any{
		"deploymentMode": "hybrid", "domain": "h1.example.com", "platform": "azure", "products": map[string]any{"trustguard": true},
		"imageRegistry": "mirror.example.com", "postgresql": map[string]any{"deploy": true}, "redis": map[string]any{"deploy": true},
		"observability": map[string]any{"operationalTelemetry": false},
	}}
	var out bytes.Buffer
	o := opts{}
	if _, err := ask(context.Background(), prompt.Scripted(strings.NewReader("\n"), &out), &out, fake.NewSimpleClientset(), stgCluster(), &o, installFlags{}, files); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if o.gateway != "gateway-system/shared" || !strings.Contains(out.String(), "HTTPRoutes on Gateway gateway-system/shared (kgateway, 192.0.2.10)") {
		t.Errorf("gateway = %q\n%s", o.gateway, out.String())
	}

	// With an IngressClass, Ingress stays the default.
	cluster := stgCluster()
	cluster.IngressClasses = []string{"nginx"}
	o = opts{}
	if _, err := ask(context.Background(), prompt.Scripted(strings.NewReader("\n"), &out), &out, fake.NewSimpleClientset(), cluster, &o, installFlags{}, files); err != nil {
		t.Fatal(err)
	}
	if o.gateway != "" {
		t.Errorf("chose Gateway %q over an existing IngressClass by default", o.gateway)
	}

	// A provider in the files is not asked about.
	withProvider := values.Merge(map[string]any{}, files)
	withProvider = values.Merge(withProvider, map[string]any{"global": map[string]any{"ingress": map[string]any{"provider": "azure"}}})
	o = opts{}
	if _, err := ask(context.Background(), prompt.Scripted(strings.NewReader(""), &out), &out, fake.NewSimpleClientset(), stgCluster(), &o, installFlags{}, withProvider); err != nil {
		t.Fatalf("asked about exposure the files answer: %v", err)
	}
}

func TestGatewayFlag(t *testing.T) {
	o := opts{gateway: "gateway-system/shared:https"}
	vals, err := o.effectiveValues(values.Inputs{Platform: "azure"})
	if err != nil {
		t.Fatal(err)
	}
	if got := exposure(vals); got != "HTTPRoutes on Gateway gateway-system/shared:https" {
		t.Errorf("exposure = %q (values %v)", got, values.Get(vals, "global", "ingress"))
	}
	if _, err := (&opts{gateway: "shared"}).effectiveValues(values.Inputs{}); err == nil {
		t.Error("accepted --gateway without a namespace")
	}
	if exposure(values.Generate(values.Inputs{Platform: "aws"})) != "" {
		t.Error("an Ingress install described as HTTPRoutes")
	}
}

// telemetryFiles answer every install question except operational telemetry.
func telemetryFiles(mode string) map[string]any {
	global := map[string]any{
		"domain": "t.example.com", "platform": "aws", "products": map[string]any{"trustgate": true},
		"imageRegistry": "mirror.example.com", "postgresql": map[string]any{"deploy": true}, "redis": map[string]any{"deploy": true},
	}
	if mode != "" {
		global["deploymentMode"] = mode
	}
	return map[string]any{"global": global}
}

func TestAskOperationalTelemetry(t *testing.T) {
	// External and saas installs also ask about email; these tests are not about it.
	t.Setenv("NT_EMAIL_PROVIDER", "none")
	t.Setenv("ONPREM_SUPERADMIN_EMAIL", "admin@example.com")
	t.Setenv("ONPREM_SUPERADMIN_PASSWORD", "correct-horse-battery")
	cases := []struct {
		name, mode, input string
		want              bool
		where             string
	}{
		{"hybrid by default, yes", "", "\ny\n", true, "to NeuralTrust, to help support diagnose your gateway"},
		{"hybrid, Enter keeps no", "hybrid", "\n", false, "to NeuralTrust, to help support diagnose your gateway"},
		{"external, yes", "external", "\nyes\n", true, "to your own in-cluster collector"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			o := opts{}
			if _, err := ask(context.Background(), prompt.Scripted(strings.NewReader(c.input), &out), &out,
				fake.NewSimpleClientset(), &detect.Cluster{Platform: "aws"}, &o, installFlags{}, telemetryFiles(c.mode)); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if o.telemetry.v == nil || *o.telemetry.v != c.want {
				t.Errorf("operational telemetry = %q, want %v", o.telemetry.String(), c.want)
			}
			for _, s := range []string{c.where, "ntctl upgrade --operational-telemetry=true", "[y/N]"} {
				if !strings.Contains(out.String(), s) {
					t.Errorf("question does not say %q:\n%s", s, out.String())
				}
			}
			if c.mode == "external" && strings.Contains(out.String(), "to NeuralTrust") {
				t.Errorf("an external install was told its telemetry goes to NeuralTrust:\n%s", out.String())
			}
			if c.mode != "external" && !strings.Contains(out.String(), "no traces") {
				t.Errorf("a hybrid install was not told that no traces leave:\n%s", out.String())
			}
		})
	}
}

func TestAskTelemetryNotAskedWhenSettled(t *testing.T) {
	on := true
	for name, o := range map[string]opts{
		"flag": {telemetry: optionalBool{v: &on}},
		"none": {},
	} {
		files := telemetryFiles("hybrid")
		var out bytes.Buffer
		in := prompt.Scripted(strings.NewReader(""), &out)
		if name == "none" {
			// Without a terminal nothing is asked and nothing is chosen, so
			// the install default (off) applies.
			in = prompt.New(context.Background(), strings.NewReader(""), &out, false)
		}
		if _, err := ask(context.Background(), in, &out, fake.NewSimpleClientset(), &detect.Cluster{Platform: "aws"}, &o, installFlags{}, files); err != nil {
			t.Fatalf("%s: asked anyway: %v\n%s", name, err, out.String())
		}
		if strings.Contains(out.String(), "Operational telemetry") {
			t.Errorf("%s: asked about operational telemetry:\n%s", name, out.String())
		}
	}
}

func TestAskMode(t *testing.T) {
	// External and saas installs also ask about email; these tests are not about it.
	t.Setenv("NT_EMAIL_PROVIDER", "none")
	files := map[string]any{"global": map[string]any{
		"domain": "m.example.com", "platform": "aws", "products": map[string]any{"trustguard": true, "dataPlane": false},
		"imageRegistry": "mirror.example.com", "observability": map[string]any{"operationalTelemetry": false},
	}}
	run := func(o *opts, in *prompt.Prompter, out *bytes.Buffer) error {
		_, err := ask(context.Background(), in, out, fake.NewSimpleClientset(), &detect.Cluster{Platform: "aws"}, o, installFlags{}, files)
		return err
	}

	// Choosing external records it, asks no hybrid datastore question, and
	// asks for the console's first admin.
	var out bytes.Buffer
	o := opts{}
	if err := run(&o, prompt.Scripted(strings.NewReader("2\nadmin@example.com\ncorrect-horse-battery\ncorrect-horse-battery\n"), &out), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if o.mode != "external" || !strings.Contains(out.String(), "Mode external: PostgreSQL and Redis run in the cluster") {
		t.Errorf("mode = %q\n%s", o.mode, out.String())
	}

	// --mode is not asked again; nor is a mode the files set.
	t.Setenv("ONPREM_SUPERADMIN_EMAIL", "admin@example.com")
	t.Setenv("ONPREM_SUPERADMIN_PASSWORD", "correct-horse-battery")
	for name, o := range map[string]opts{"flag": {mode: "SaaS"}} {
		out.Reset()
		if err := run(&o, prompt.Scripted(strings.NewReader(""), &out), &out); err != nil {
			t.Fatalf("%s: asked anyway: %v\n%s", name, err, out.String())
		}
		if o.mode != "saas" {
			t.Errorf("%s: mode = %q, want saas", name, o.mode)
		}
	}
	if _, err := (&opts{mode: "mars"}).effectiveValues(values.Inputs{}); err == nil || !strings.Contains(err.Error(), "--mode must be one of hybrid, external, saas") {
		t.Errorf("an unknown mode: %v", err)
	}
	vals, err := (&opts{mode: "external", products: "trustgate"}).effectiveValues(installDefaults("aws"))
	if err != nil {
		t.Fatal(err)
	}
	if values.DeploymentMode(vals) != "external" || values.Get(vals, "agentgateway") != nil {
		t.Errorf("--mode external values = %v; want the mode and no token references", vals)
	}
	if len(managedSecrets(vals)) != 1 {
		t.Errorf("an external install manages %v; want only the pull Secret", managedSecrets(vals))
	}
}

func TestAskAdmin(t *testing.T) {
	// External and saas installs also ask about email; these tests are not about it.
	t.Setenv("NT_EMAIL_PROVIDER", "none")
	ctx := context.Background()
	external := func() *opts { return &opts{mode: "external"} }
	adminFiles := func() map[string]any {
		return map[string]any{"global": map[string]any{
			"domain": "a.example.com", "platform": "aws", "products": map[string]any{"trustguard": true, "dataPlane": false},
			"imageRegistry": "mirror.example.com", "observability": map[string]any{"operationalTelemetry": false},
		}}
	}
	files := adminFiles()
	ask1 := func(in *prompt.Prompter, out *bytes.Buffer, cs *fake.Clientset, o *opts, f installFlags, files map[string]any) (setup.Answers, error) {
		return ask(ctx, in, out, cs, &detect.Cluster{Platform: "aws"}, o, f, files)
	}

	// Asked on a terminal: a short password and a typo are asked again.
	var out bytes.Buffer
	a, err := ask1(prompt.Scripted(strings.NewReader("nobody\nadmin@example.com\nshort\nshort\ncorrect-horse-battery\ncorrect-horse-batery\ncorrect-horse-battery\ncorrect-horse-battery\n"), &out),
		&out, fake.NewClientset(), external(), installFlags{}, files)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if a.Admin == nil || a.Admin.Email != "admin@example.com" || a.Admin.Password != "correct-horse-battery" {
		t.Fatalf("admin = %+v", a.Admin)
	}
	for _, want := range []string{"Enter an email address", "at least 12 characters", "The passwords differ"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "correct-horse") {
		t.Errorf("the password was echoed:\n%s", out.String())
	}
	sec, err := a.Secrets("nt")
	if err != nil {
		t.Fatal(err)
	}
	if last := sec[len(sec)-1]; last.Name != setup.AdminSecret || string(last.Data[setup.AdminPassKey]) != "correct-horse-battery" {
		t.Errorf("admin Secret = %+v", last)
	}
	if values.Get(a.Values(), "global", "superadmin", "existingSecret", "name") != setup.AdminSecret {
		t.Errorf("values do not name the admin Secret: %v", a.Values())
	}

	// Without a terminal and without the environment: refused, saying how.
	noTerminal := func() *prompt.Prompter { return prompt.New(ctx, strings.NewReader(""), &out, false) }
	if _, err := ask1(noTerminal(), &out, fake.NewClientset(), external(), installFlags{}, files); err == nil || !strings.Contains(err.Error(), "ONPREM_SUPERADMIN_EMAIL") {
		t.Errorf("no terminal, no env: %v", err)
	}
	// An existing Secret is kept and nothing is asked.
	cs := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: setup.AdminSecret, Namespace: ""}})
	if a, err = ask1(noTerminal(), &out, cs, external(), installFlags{}, files); err != nil || a.Admin == nil || !a.Admin.Existing {
		t.Errorf("existing Secret: %+v, %v", a.Admin, err)
	}
	// Values that name their own admin: nothing asked, nothing created.
	own := values.Merge(adminFiles(), map[string]any{"global": map[string]any{"superadmin": map[string]any{"existingSecret": map[string]any{"name": "mine"}}}})
	if a, err = ask1(noTerminal(), &out, fake.NewClientset(), external(), installFlags{}, own); err != nil || a.Admin != nil {
		t.Errorf("values with their own admin: %+v, %v", a.Admin, err)
	}
	// Values naming ntctl's own Secret, as a saved values file does: still
	// created, here from the environment.
	saved := values.Merge(adminFiles(), map[string]any{"global": map[string]any{"superadmin": map[string]any{"existingSecret": map[string]any{"name": setup.AdminSecret}}}})
	t.Setenv("ONPREM_SUPERADMIN_EMAIL", "admin@example.com")
	t.Setenv("ONPREM_SUPERADMIN_PASSWORD", "correct-horse-battery")
	if a, err = ask1(noTerminal(), &out, fake.NewClientset(), external(), installFlags{}, saved); err != nil || a.Admin == nil || a.Admin.Existing || a.Admin.Email != "admin@example.com" {
		t.Errorf("values naming %s: %+v, %v", setup.AdminSecret, a.Admin, err)
	}
	t.Setenv("ONPREM_SUPERADMIN_PASSWORD", "")
	// Print mode: no password asked.
	t.Setenv("ONPREM_SUPERADMIN_EMAIL", "admin@example.com")
	if a, err = ask1(noTerminal(), &out, fake.NewClientset(), external(), installFlags{secretsMode: "print"}, files); err != nil || a.Admin == nil || a.Admin.Password != "" {
		t.Errorf("print mode: %+v, %v", a.Admin, err)
	}
	// Hybrid never asks.
	if a, err = ask1(noTerminal(), &out, fake.NewClientset(), &opts{}, installFlags{}, values.Merge(adminFiles(), map[string]any{"global": map[string]any{"postgresql": map[string]any{"deploy": true}, "redis": map[string]any{"deploy": true}}})); err != nil || a.Admin != nil {
		t.Errorf("hybrid: %+v, %v", a.Admin, err)
	}
}

func TestInstalledMessage(t *testing.T) {
	mode := func(m string) map[string]any {
		return map[string]any{"global": map[string]any{"deploymentMode": m, "domain": "p.example.com"}}
	}
	cases := map[string][]string{
		"hybrid":   {"finish the setup in the NeuralTrust console"},
		"external": {"https://app.p.example.com"},
		"saas":     {"https://app.p.example.com", "export-controlplane-ca.sh", "global.controlPlane.domain: p.example.com"},
	}
	for m, wants := range cases {
		got := installedMessage(mode(m), true)
		for _, w := range append(wants, "Create the DNS records above") {
			if !strings.Contains(got, w) {
				t.Errorf("%s: message lacks %q:\n%s", m, w, got)
			}
		}
	}
	// Hosts under an OpenShift router's wildcard need no records.
	if got := installedMessage(mode("external"), false); strings.Contains(got, "DNS") || !strings.HasPrefix(got, "Installed. Sign in to this install's console at https://app.p.example.com.") {
		t.Errorf("no DNS needed: message = %q", got)
	}
	if got := installedMessage(mode("hybrid"), false); got != "Installed. Finish the setup in the NeuralTrust console." {
		t.Errorf("hybrid, no DNS needed: message = %q", got)
	}
}

func TestControlPlaneFlag(t *testing.T) {
	vals, err := (&opts{controlPlane: "cp.example.com"}).effectiveValues(installDefaults("aws"))
	if err != nil {
		t.Fatal(err)
	}
	if d, explicit := values.DialedControlPlane(vals); d != "cp.example.com" || !explicit {
		t.Errorf("--control-plane: dials %q (explicit %v)", d, explicit)
	}
	for _, bad := range []string{"https://cp.example.com", "cp.example.com:443", "localhost", "cp.example.com/x"} {
		if _, err := (&opts{controlPlane: bad}).effectiveValues(values.Inputs{}); err == nil {
			t.Errorf("--control-plane %q accepted", bad)
		}
	}
	// Signed in to another control plane's console, a new install refuses
	// rather than dial a control plane that would reject the tokens.
	if _, err := pointAtConsole(vals, "neuraltrust.ai", true); err == nil || !strings.Contains(err.Error(), "cp.example.com") {
		t.Errorf("explicit control plane vs console: %v", err)
	}
}

func TestAskProductsOnlyForHybrid(t *testing.T) {
	// External and saas installs also ask about email; these tests are not about it.
	t.Setenv("NT_EMAIL_PROVIDER", "none")
	t.Setenv("ONPREM_SUPERADMIN_EMAIL", "admin@example.com")
	t.Setenv("ONPREM_SUPERADMIN_PASSWORD", "correct-horse-battery")
	files := func(mode string) map[string]any {
		return map[string]any{"global": map[string]any{
			"deploymentMode": mode, "domain": "p.example.com", "platform": "aws", "imageRegistry": "mirror.example.com",
			"observability": map[string]any{"operationalTelemetry": false},
			"postgresql":    map[string]any{"deploy": true}, "redis": map[string]any{"deploy": true},
		}}
	}
	for _, mode := range []string{"external", "saas"} {
		var out bytes.Buffer
		o := opts{}
		if _, err := ask(context.Background(), prompt.Scripted(strings.NewReader("\n"), &out), &out,
			fake.NewSimpleClientset(), &detect.Cluster{Platform: "aws"}, &o, installFlags{}, files(mode)); err != nil {
			t.Fatalf("%s: %v\n%s", mode, err, out.String())
		}
		if strings.Contains(out.String(), "Products") || o.products != "" {
			t.Errorf("%s: TrustGate and TrustGuard run, so no product list is asked:\n%s", mode, out.String())
		}
		// data-plane-api is the one choice, opt-in: Enter leaves it off.
		if !strings.Contains(out.String(), "Deploy data-plane-api") || o.dataPlane.v == nil || *o.dataPlane.v {
			t.Errorf("%s: data-plane-api should be asked and default to off (got %v):\n%s", mode, o.dataPlane.v, out.String())
		}
		o = opts{products: "trustgate"}
		_, err := ask(context.Background(), prompt.Scripted(strings.NewReader(""), &out), &out,
			fake.NewSimpleClientset(), &detect.Cluster{Platform: "aws"}, &o, installFlags{}, files(mode))
		if err == nil || !strings.Contains(err.Error(), "--products applies to hybrid installs") {
			t.Errorf("%s: --products should be refused, got %v", mode, err)
		}
	}
	var out bytes.Buffer
	o := opts{}
	if _, err := ask(context.Background(), prompt.Scripted(strings.NewReader("\n\n"), &out), &out,
		fake.NewSimpleClientset(), &detect.Cluster{Platform: "aws"}, &o, installFlags{}, files("hybrid")); err != nil {
		t.Fatalf("hybrid: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "Products, comma-separated") {
		t.Errorf("hybrid still asks for its products:\n%s", out.String())
	}
	if o.products != "trustgate,trustguard" {
		t.Errorf("hybrid products default to TrustGate and TrustGuard, data-plane-api opt-in: got %q", o.products)
	}
	if strings.Contains(out.String(), "Deploy data-plane-api") {
		t.Errorf("hybrid chooses data-plane-api in its product list, not a separate question:\n%s", out.String())
	}
}

// The command print mode ends with is run as printed, so install must accept it.
func TestPrintSecretsFollowUpParses(t *testing.T) {
	var out bytes.Buffer
	file := filepath.Join(t.TempDir(), "values.yaml")
	if err := printSecrets(context.Background(), &out, fake.NewClientset(), "team-a", nil, "", file, map[string]any{}); err != nil {
		t.Fatal(err)
	}
	_, cmd, ok := strings.Cut(out.String(), "Then install with:\n")
	if !ok {
		t.Fatalf("no follow-up command:\n%s", out.String())
	}
	args := strings.Fields(cmd)
	if len(args) < 2 || args[0] != "ntctl" || args[1] != "install" {
		t.Fatalf("follow-up is not an install: %q", cmd)
	}
	var o opts
	if err := parse(newFlags("install", installSummary, &out, &o, true), args[2:]); err != nil {
		t.Fatalf("%q does not parse: %v", cmd, err)
	}
	if o.kube.Namespace != "team-a" || len(o.valueFiles) != 1 || o.valueFiles[0] != file {
		t.Errorf("parsed namespace %q and values %v from %q", o.kube.Namespace, o.valueFiles, cmd)
	}
}

func TestAskEmail(t *testing.T) {
	in := prompt.New(context.Background(), strings.NewReader(""), &bytes.Buffer{}, false)
	if e, err := askEmail(in, false); err != nil || e != nil {
		t.Errorf("without a terminal or NT_EMAIL_PROVIDER, email stays off: %+v, %v", e, err)
	}
	t.Setenv("NT_EMAIL_PROVIDER", "resend")
	t.Setenv("NT_EMAIL_FROM", "alerts@example.com")
	t.Setenv("NT_RESEND_API_KEY", "re_CANARY")
	e, err := askEmail(in, false)
	if err != nil || e.Provider != "resend" || e.From != "alerts@example.com" || e.APIKey != "re_CANARY" {
		t.Errorf("resend from the environment: %+v, %v", e, err)
	}
	if e, err := askEmail(in, true); err != nil || e.APIKey != "<RESEND_API_KEY>" {
		t.Errorf("printed, the key is a placeholder: %+v, %v", e, err)
	}
	t.Setenv("NT_EMAIL_PROVIDER", "ses")
	t.Setenv("NT_SES_REGION", "eu-west-1")
	if e, err := askEmail(in, false); err != nil || e.SESRegion != "eu-west-1" || e.AccessKeyID != "" {
		t.Errorf("SES without keys uses the IAM role: %+v, %v", e, err)
	}
	t.Setenv("NT_EMAIL_PROVIDER", "smtp")
	t.Setenv("NT_SMTP_HOST", "relay.example.com")
	t.Setenv("NT_SMTP_SECURE", "false")
	if e, err := askEmail(in, false); err != nil || e.SMTPHost != "relay.example.com" || e.SMTPPort != 587 || e.SMTPSecure || e.Password != "" {
		t.Errorf("an SMTP relay without login: %+v, %v", e, err)
	}
	t.Setenv("NT_EMAIL_PROVIDER", "pigeon")
	if _, err := askEmail(in, false); err == nil {
		t.Error("an unknown provider should fail")
	}
	t.Setenv("NT_EMAIL_PROVIDER", "none")
	if e, err := askEmail(in, false); err != nil || e != nil {
		t.Errorf("none: %+v, %v", e, err)
	}
}

// TestDedicatedIsReadNotChanged: a dedicated release reads as a data plane,
// and ntctl refuses to change it, since its controller owns its values.
func TestDedicatedIsReadNotChanged(t *testing.T) {
	if got := describeMode("dedicated"); !strings.HasPrefix(got, "dedicated (one product's data plane") {
		t.Errorf("describeMode = %q", got)
	}
	ded := map[string]any{"global": map[string]any{"deploymentMode": "dedicated"}}
	err := notDedicated("plane-1", "tenant-a", ded)
	if err == nil || !strings.Contains(err.Error(), "controller that created it") || !strings.Contains(err.Error(), "ntctl doctor") {
		t.Errorf("notDedicated = %v", err)
	}
	for _, mode := range []string{"", "hybrid", "external", "saas"} {
		if err := notDedicated("r", "ns", map[string]any{"global": map[string]any{"deploymentMode": mode}}); err != nil {
			t.Errorf("mode %q refused: %v", mode, err)
		}
	}
}

// A dry run needs the first admin's address, not the password.
func TestAskAdminDryRun(t *testing.T) {
	t.Setenv(setup.AdminEmailKey, "admin@example.com")
	t.Setenv(setup.AdminPassKey, "")
	in := prompt.New(context.Background(), strings.NewReader(""), &bytes.Buffer{}, false)
	ad, err := askAdmin(context.Background(), in, &bytes.Buffer{}, fake.NewClientset(), "nt", installFlags{dryRun: true})
	if err != nil || ad.Email != "admin@example.com" || ad.Password != "" {
		t.Fatalf("admin = %+v, err = %v", ad, err)
	}
	t.Setenv(setup.AdminPassKey, "short")
	if _, err := askAdmin(context.Background(), in, &bytes.Buffer{}, fake.NewClientset(), "nt", installFlags{dryRun: true}); err == nil {
		t.Error("a dry run accepts a password the install refuses")
	}
}

// A dry run lists the Secrets and the chart's resources and only reads.
func TestPrintDryRun(t *testing.T) {
	objs, err := manifest.Parse(hookRelease("cache.example.com", "6379"))
	if err != nil {
		t.Fatal(err)
	}
	cs := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "there", Namespace: "nt"}})
	create := []*corev1.Secret{
		{ObjectMeta: metav1.ObjectMeta{Name: "there"}, Data: map[string][]byte{"k": []byte("CANARY")}},
		{ObjectMeta: metav1.ObjectMeta{Name: "new"}, Data: map[string][]byte{"k": []byte("CANARY")}},
	}
	need := map[api.Product][]secrets.Spec{api.TrustGate: {{Name: "token", Key: "k"}}}
	var out bytes.Buffer
	f := installFlags{dryRun: true, egress: egressFlags{on: true}}
	if err := printDryRun(context.Background(), &out, &prepared{cs: cs, objects: objs}, "nt", create, need, f); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"  new\n", "  there  (already in the namespace)\n", "  token\n", " added", "cache.example.com", "Dry run: nothing was changed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "CANARY") {
		t.Errorf("the output holds a credential:\n%s", out.String())
	}
	for _, a := range cs.Actions() {
		if a.GetVerb() != "get" && a.GetVerb() != "list" {
			t.Errorf("a dry run did %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
}
