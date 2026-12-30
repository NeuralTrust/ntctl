package manifest

import (
	"strings"
	"testing"
)

func TestAnalyseEmail(t *testing.T) {
	// app is the console with these env entries, as the chart renders them.
	app := func(env ...string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: control-plane-app\nspec:\n  template:\n    spec:\n      containers:\n      - name: app\n        env:\n        - " + strings.Join(env, "\n        - ") + "\n"
	}
	val := func(name, v string) string { return `{name: ` + name + `, value: "` + v + `"}` }
	ref := func(name, secret, key string) string {
		return `{name: ` + name + `, valueFrom: {secretKeyRef: {name: ` + secret + `, key: ` + key + `, optional: true}}}`
	}
	resend := val("AUTH_EMAIL_PROVIDER", "resend")
	smtp := []string{val("AUTH_EMAIL_PROVIDER", "smtp"), val("SMTP_HOST", "mail.example.com"), val("SMTP_PORT", "587")}
	const own = "---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: control-plane-secrets\ndata:\n  resend-api-key: eA==\n"
	for _, c := range []struct{ name, render, secrets, egress string }{
		{"no provider", app(val("X", "y")), "", ""},
		{"email off", app(resend, ref("RESEND_API_KEY", "control-plane-secrets", "resend-api-key")), "", ""},
		{"key in the values", app(resend, ref("RESEND_API_KEY", "control-plane-secrets", "resend-api-key")) + own, "", "api.resend.com:443"},
		{"own Secret", app(resend, ref("RESEND_API_KEY", "email-credentials", "RESEND_API_KEY")), "email-credentials/RESEND_API_KEY", "api.resend.com:443"},
		{"required Secret", app(resend, `{name: RESEND_API_KEY, valueFrom: {secretKeyRef: {name: resend-secrets, key: RESEND_API_KEY}}}`), "", "api.resend.com:443"},
		{"key in extraEnv", app(resend, val("RESEND_API_KEY", "re_x")), "", "api.resend.com:443"},
		{"SES with a role", app(val("AUTH_EMAIL_PROVIDER", "ses"), val("AWS_SES_REGION", "eu-west-1")), "", "email.eu-west-1.amazonaws.com:443"},
		// The chart emits RESEND_API_KEY for every provider; only the
		// chosen provider's credential counts.
		{"SES with keys", app(val("AUTH_EMAIL_PROVIDER", "ses"), val("AWS_SES_REGION", "cn-north-1"), ref("RESEND_API_KEY", "mail", "RESEND_API_KEY"),
			ref("AWS_ACCESS_KEY_ID", "mail", "ID"), ref("AWS_SECRET_ACCESS_KEY", "mail", "KEY")), "mail/ID mail/KEY", "email.cn-north-1.amazonaws.com.cn:443"},
		{"SMTP over TLS", app(append(smtp, val("SMTP_SECURE", "true"), ref("SMTP_PASS", "mail", "SMTP_PASSWORD"))...), "mail/SMTP_PASSWORD", "smtps://mail.example.com:587"},
		{"SMTP with STARTTLS, no login", app(append(smtp, val("SMTP_SECURE", "false"))...), "", "smtp://mail.example.com:587"},
		{"SMTP in the cluster", app(val("AUTH_EMAIL_PROVIDER", "smtp"), val("SMTP_HOST", "relay.mail.svc.cluster.local"), val("SMTP_PORT", "25")), "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			objs, err := Parse(c.render)
			if err != nil {
				t.Fatal(err)
			}
			n := Analyse(objs)
			var secrets []string
			if n.Email != nil {
				for _, s := range n.Email.Secrets {
					secrets = append(secrets, s.Name+"/"+s.Key)
				}
			}
			if got := strings.Join(secrets, " "); got != c.secrets {
				t.Errorf("secrets = %q, want %q", got, c.secrets)
			}
			if got := strings.Join(n.EmailEgress(), " "); got != c.egress {
				t.Errorf("egress = %q, want %q", got, c.egress)
			}
			if len(n.Egress) != 0 {
				t.Errorf("email is in the endpoints the platform needs: %v", n.Egress)
			}
		})
	}
}
