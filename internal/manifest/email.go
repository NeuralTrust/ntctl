package manifest

import (
	"net"
	"strings"
)

// Email is how the console sends mail (sign-in links, invitations, alerts):
// the platform runs without it, so the chart reads its credential optionally
// and a mistake in it shows nowhere else.
type Email struct {
	// Provider is resend, smtp or ses.
	Provider string
	// Secrets are the keys of the operator's own Secret
	// (global.email.existingSecret) the credential is read from, when the
	// chart reads them optionally. The other references are in Needs.Secrets.
	Secrets []SecretRef
	// Addr is what the console dials to send, as `ntctl probe --addr` takes
	// it: host:port over HTTPS, or smtp://host:port or smtps://host:port. It
	// is empty when the server is in the cluster or named by its IP address,
	// or when no email is set up.
	Addr string
}

// consoleSecret is the chart's own Secret for the console. It holds the email
// credential when the values give it inline.
const consoleSecret = "control-plane-secrets" // #nosec G101 -- a Secret's name, not a credential

// emailCredentials are the variables the console reads each provider's
// credential from.
var emailCredentials = map[string][]string{
	"resend": {"RESEND_API_KEY"},
	"smtp":   {"SMTP_PASS"},
	"ses":    {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"},
}

// email reads the console's email settings, or nil when objs has no console
// or its chart names no provider. created are the Secrets the release makes.
func email(objs []Object, created map[string]bool) *Email {
	env := map[string]any{}
	rendered := map[string]bool{}
	for _, o := range objs {
		switch {
		case o.Kind()+"/"+o.Name() == console:
			for _, c := range list(podSpec(o)["containers"]) {
				for _, e := range list(dig(c, "env")) {
					if name, _ := dig(e, "name").(string); name != "" {
						env[name] = e
					}
				}
			}
		case o.Kind() == "Secret":
			for _, field := range []string{"data", "stringData"} {
				m, _ := o[field].(map[string]any)
				for k, v := range m {
					if s, _ := v.(string); s != "" {
						rendered[o.Name()+"/"+k] = true
					}
				}
			}
		}
	}
	value := func(name string) string {
		s, _ := dig(env[name], "value").(string)
		return strings.TrimSpace(s)
	}
	e := Email{Provider: strings.ToLower(value("AUTH_EMAIL_PROVIDER"))}
	vars, known := emailCredentials[e.Provider]
	if !known {
		return nil
	}
	credential := false
	for _, v := range vars {
		if value(v) != "" {
			credential = true
		}
		name, _ := dig(env[v], "valueFrom", "secretKeyRef", "name").(string)
		key, _ := dig(env[v], "valueFrom", "secretKeyRef", "key").(string)
		optional, _ := dig(env[v], "valueFrom", "secretKeyRef", "optional").(bool)
		switch {
		case name == "":
		case optional && name == consoleSecret:
			// What the chart points at when the values set no credential:
			// without the key, the operator asked for none.
			credential = credential || rendered[name+"/"+key]
		default:
			credential = true
			if optional && !created[name] {
				e.Secrets = append(e.Secrets, SecretRef{Name: name, Key: key, By: console})
			}
		}
	}
	switch e.Provider {
	case "resend":
		// The provider is resend by default; only a credential turns it on.
		if credential {
			e.Addr = "api.resend.com:443"
		}
	case "ses":
		if region := value("AWS_SES_REGION"); region != "" {
			domain := "amazonaws.com"
			if strings.HasPrefix(region, "cn-") {
				domain += ".cn"
			}
			e.Addr = "email." + region + "." + domain + ":443"
		}
	case "smtp":
		host, port := value("SMTP_HOST"), value("SMTP_PORT")
		if addr := net.JoinHostPort(host, port); host != "" && port != "" && external(addr) {
			// The console takes anything but "false" as TLS from the start.
			scheme := "smtps://"
			if value("SMTP_SECURE") == "false" {
				scheme = "smtp://"
			}
			e.Addr = scheme + addr
		}
	}
	return &e
}
