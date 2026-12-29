// Package redact removes secrets from what ntctl shows or hands to support:
// values, Kubernetes objects and log lines. It errs on the side of removing
// too much. The rules are listed in Rules, which is published with every
// support bundle.
package redact

import (
	"regexp"
	"strings"
)

// Mask replaces a removed value.
const Mask = "[REDACTED]"

// Rules describes what is removed, for the bundle's README and the docs.
var Rules = []string{
	"Kubernetes Secrets: only their names, types and key names are collected, never a value.",
	"Any value whose key or variable name contains password, passwd, pwd, secret, token, apikey, api_key, api-key, private key, credential, dsn, connection string, jwt, cookie or signing (key names ending in \"name\", which name a Secret rather than hold one, are kept).",
	"Passwords in URLs: scheme://user:[REDACTED]@host.",
	"JSON Web Tokens (eyJ….….…).",
	"PEM private keys (-----BEGIN … PRIVATE KEY-----).",
	"Bearer and Basic authorization values.",
	"key=value and key: value pairs in text and logs whose key matches the names above. A value that is one of the words error messages use there (such as invalid, malformed, missing, expired, want or rpc) is kept, so \"token: malformed jwt\" stays readable.",
}

var (
	sensitiveKey = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential|dsn|connection[_-]?string|jwt|cookie|signing)`)

	urlCreds  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]*:)[^@\s/]+@`)
	jwt       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+`)
	pem       = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	pemEscape = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(\\n|[^"'])*?-----END [A-Z ]*PRIVATE KEY-----`)
	authz     = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	pair      = regexp.MustCompile(`(?i)(["']?[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential|dsn|jwt|cookie|signing)[\w.-]*["']?[ \t]*[:=][ \t]*)("[^"\n]*"|'[^'\n]*'|[^\s,;}&]+)`)
)

// messageWords are the words a log message puts after a sensitive key when it
// describes a failure rather than holds a value: Go wraps errors as
// "parse token: <cause>", so "token: invalid signature", "jwt: want 3
// segments" or "token: rpc error". A value equal to one of them, ignoring
// case and trailing punctuation, is kept; every other value is masked. Only
// unquoted values qualify, since a quoted one is an assignment.
var messageWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`
		a an the is are was were be been has have had does did do
		no not none nil null empty nothing unset undefined true false
		invalid malformed missing expired revoked required wrong bad unknown
		unexpected unsupported illegal incorrect mismatch mismatched too
		failed refused rejected denied unauthorized unauthenticated forbidden
		cannot could unable must should want wants expected got
		rpc eof context open read dial parse parsing decode decoding
		verify verification signature format length`) {
		messageWords[w] = true
	}
}

// messageWord reports whether an unquoted value is a word of a message. The
// value may end with the quote that closes a JSON log line's string.
func messageWord(v string) bool {
	if strings.HasPrefix(v, `"`) || strings.HasPrefix(v, "'") {
		return false
	}
	return messageWords[strings.ToLower(strings.TrimRight(v, `.:)"'\`))]
}

// padding reports whether an unquoted value is only the end of a base64
// string: "=" and what closes the string around it. The "key" before it is
// then base64 text that happens to spell a sensitive word, as in "…pwd…==".
// Masking the "=" would hide nothing, and would keep a caller that knows the
// whole value from finding it.
func padding(v string) bool {
	return strings.HasPrefix(v, "=") && strings.Trim(v, "=\"'`\\)]") == ""
}

// SensitiveKey reports whether a key or variable name suggests its value is a
// secret.
func SensitiveKey(k string) bool {
	if strings.HasSuffix(strings.ToLower(k), "name") {
		return false
	}
	return sensitiveKey.MatchString(k)
}

// Text removes secrets from free text such as a log line or a config file.
func Text(s string) string {
	s = pem.ReplaceAllString(s, Mask)
	s = pemEscape.ReplaceAllString(s, Mask)
	s = urlCreds.ReplaceAllString(s, "${1}"+Mask+"@")
	s = jwt.ReplaceAllString(s, Mask)
	s = authz.ReplaceAllString(s, "${1} "+Mask)
	s = pair.ReplaceAllStringFunc(s, func(m string) string {
		sub := pair.FindStringSubmatch(m)
		key := strings.Trim(strings.TrimRight(sub[1], ":= \t"), `"'`)
		if !SensitiveKey(key) || messageWord(sub[2]) || padding(sub[2]) {
			return m
		}
		return sub[1] + Mask
	})
	return s
}

// Value removes secrets from a decoded YAML or JSON document in place and
// returns it:
//   - a string under a sensitive key is masked;
//   - an {name: X, value: Y} pair, as in a container's env, masks Y when X is
//     sensitive;
//   - every other string goes through Text.
func Value(v any) any {
	switch t := v.(type) {
	case map[string]any:
		if name, ok := t["name"].(string); ok && SensitiveKey(name) {
			if _, ok := t["value"].(string); ok {
				t["value"] = Mask
			}
		}
		for k, child := range t {
			if s, ok := child.(string); ok && SensitiveKey(k) && s != "" {
				t[k] = Mask
				continue
			}
			t[k] = Value(child)
		}
		return t
	case []any:
		for i := range t {
			t[i] = Value(t[i])
		}
		return t
	case string:
		return Text(t)
	}
	return v
}
