package redact

import (
	"strings"
	"testing"
)

// Fixtures are assembled at run time so that secret scanners reading the
// source never meet something shaped like a real JWT or private key.
var (
	fakeJWT = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUlkifQ.c2lnbmF0dXJlQ0FOQVJZ"
	pemKind = "PRIVATE" + " KEY"
)

func pemBlock(kind, body string) string {
	return "-----BEGIN " + kind + "-----" + body + "-----END " + kind + "-----"
}

func TestText(t *testing.T) {
	cases := []struct{ in, keep string }{
		{"connecting to postgres://nt:CANARY@db:5432/nt?sslmode=require", "postgres://nt:" + Mask + "@db:5432/nt"},
		{"rediss://:CANARY@cache:6380", "rediss://:" + Mask + "@cache"},
		{"auth " + fakeJWT + " ok", "auth " + Mask + " ok"},
		{"Authorization: Bearer CANARYCANARY123", "Bearer " + Mask},
		{`level=info password=CANARY user=nt`, "password=" + Mask + " user=nt"},
		{`{"api_key": "CANARY", "region": "eu"}`, `"api_key": ` + Mask + `, "region": "eu"`},
		{"token: CANARY\nhost: db", "token: " + Mask + "\nhost: db"},
		{`"private_key": "` + pemBlock(pemKind, `\nCANARY\n`) + `\n"`, Mask},
		{pemBlock("RSA "+pemKind, "\nCANARY\n"), Mask},
		{"secretName=my-secret secret_name: other", "secretName=my-secret secret_name: other"},
	}
	for _, c := range cases {
		got := Text(c.in)
		if strings.Contains(got, "CANARY") {
			t.Errorf("Text(%q) = %q still holds the secret", c.in, got)
		}
		if !strings.Contains(got, c.keep) {
			t.Errorf("Text(%q) = %q, want it to keep %q", c.in, got, c.keep)
		}
	}
}

// A word of an error message after a sensitive key is kept; a value is not,
// even next to one.
func TestTextKeepsMessageWords(t *testing.T) {
	keep := []string{
		"config: reading tenant from ENROLMENT_TOKEN: malformed jwt: want 3 segments",
		"configsync: transport refused the token: rpc error: code = Unauthenticated desc = missing or invalid config-sync token",
		"verify token: invalid signature",
		"parse jwt: Malformed.",
		"enableToken: true",
		"API_KEY=missing",
		`{"level":"ERROR","error":"parse jwt: malformed"}`,
		`{"msg":"{\"error\":\"verify token: expired\"}"}`,
	}
	for _, in := range keep {
		if got := Text(in); got != in {
			t.Errorf("Text(%q) = %q, want it unchanged", in, got)
		}
	}
	mask := []string{
		"token: CANARY invalid",
		"password=CANARY",
		`password: "invalid-CANARY"`,
		"jwt: malformedCANARY",
		"secret: CANARY: invalid",
		`"token": "invalid"`,
		`{"error":"token: CANARY"}`,
	}
	for _, in := range mask {
		got := Text(in)
		if strings.Contains(got, "CANARY") || !strings.Contains(got, Mask) {
			t.Errorf("Text(%q) = %q, want the value masked", in, got)
		}
	}
}

func TestValue(t *testing.T) {
	doc := map[string]any{
		"global": map[string]any{
			"postgresql": map[string]any{"host": "db", "password": "CANARY", "passwordSecret": map[string]any{"name": "pg", "key": "password"}},
			"redis":      map[string]any{"existingSecret": map[string]any{"name": "cache"}},
		},
		"env": []any{
			map[string]any{"name": "DB_PASSWORD", "value": "CANARY"},
			map[string]any{"name": "DB_HOST", "value": "db"},
			map[string]any{"name": "API_TOKEN", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "t", "key": "TOKEN"}}},
		},
		"configSync": map[string]any{"token": "CANARY"},
		"url":        "https://user:CANARY@example.com/x",
	}
	Value(doc)
	s := toString(doc)
	if strings.Contains(s, "CANARY") {
		t.Fatalf("a secret survived: %s", s)
	}
	for _, keep := range []string{"db", "pg", "cache", "TOKEN", "DB_HOST"} {
		if !strings.Contains(s, keep) {
			t.Errorf("%q should be kept: %s", keep, s)
		}
	}
}

func toString(v any) string {
	var b strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, c := range t {
				b.WriteString(k + "=")
				walk(c)
				b.WriteString(" ")
			}
		case []any:
			for _, c := range t {
				walk(c)
			}
		case string:
			b.WriteString(t)
		}
	}
	walk(v)
	return b.String()
}

func TestTextKeepsYAMLStructure(t *testing.T) {
	in := "env:\n- name: TOKEN\n  valueFrom:\n    secretKeyRef:\n      name: agentgateway-config-sync\n      key: CONFIG_SYNC_TOKEN\n"
	if got := Text(in); got != in {
		t.Fatalf("Text changed YAML that holds no secret:\n%s", got)
	}
}

// Base64 that spells a sensitive word is not an assignment: masking its last
// "=" leaves the rest, which a caller masking the whole value then misses.
func TestTextKeepsBase64Padding(t *testing.T) {
	const b64 = "c2FtcGxlpwdX0xMjM0NTY3ODkwQg=="
	for _, s := range []string{b64, `{"data":"` + b64 + `"}`, "'" + b64 + "'", "data: " + b64 + "\nnext: 1"} {
		if got := Text(s); got != s {
			t.Errorf("Text(%q) = %q", s, got)
		}
	}
	for _, s := range []string{"password==hunter2", `password="hunter2"`, "DB_PASSWORD=hunter2=="} {
		if got := Text(s); strings.Contains(got, "hunter2") {
			t.Errorf("Text(%q) = %q", s, got)
		}
	}
}
