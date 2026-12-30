package preflight

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// EmailCode is the code of the check on the console's email credential.
const EmailCode = "NT-PF-015"

// withoutCredential says what the console does for each provider when its
// credential is not there.
var withoutCredential = map[string]string{
	"resend": "the console sends no email: no sign-in links, no invitations",
	"smtp":   "the console connects to the mail server without a login, which the server may refuse",
	"ses":    "the console falls back to its pod's IAM role, and sends no email when that role may not use SES",
}

// email warns when the Secret the values name for the email credential, or a
// key of it, is not there. The chart reads it optionally, so the console
// starts without it and nothing else says why no mail arrives. A warning is
// enough: the platform runs without email.
func email(ctx context.Context, in Input) (Result, bool, error) {
	if in.Needs.Email == nil || len(in.Needs.Email.Secrets) == 0 {
		return Result{}, false, nil
	}
	var names []string
	missing := map[string][]string{} // Secret → keys it lacks
	absent := map[string]bool{}
	for _, ref := range in.Needs.Email.Secrets {
		keys, exists, err := in.Secrets(ctx, ref.Name)
		if apierrors.IsForbidden(err) {
			// Not allowed to read it: nothing to say about it.
			continue
		}
		if err != nil {
			return Result{}, false, fmt.Errorf("reading Secret %s: %w", ref.Name, err)
		}
		if !exists {
			keys, exists = in.WillCreate[ref.Name]
		}
		if exists && has(keys, ref.Key) {
			continue
		}
		absent[ref.Name] = !exists
		if !slices.Contains(names, ref.Name) {
			names = append(names, ref.Name)
		}
		missing[ref.Name] = append(missing[ref.Name], ref.Key)
	}
	if len(names) == 0 {
		return Result{}, false, nil
	}
	var what, how []string
	for _, name := range names {
		if absent[name] {
			what = append(what, fmt.Sprintf("the Secret %s is not in namespace %s", name, in.Namespace))
		} else {
			what = append(what, fmt.Sprintf("the Secret %s has no key %s", name, strings.Join(missing[name], " or ")))
		}
		how = append(how, "`"+secretCommand(in.Namespace, name, missing[name], absent[name])+"`")
	}
	r := Result{Code: EmailCode, Check: "email", Severity: Warn,
		Message: fmt.Sprintf("%s, and the console reads its email credential from it (provider %s); without it, %s", strings.Join(what, "; "), in.Needs.Email.Provider, withoutCredential[in.Needs.Email.Provider]),
		Fix:     "Run " + strings.Join(how, " and ") + ". A console that is already running reads it after a restart: `kubectl -n " + in.Namespace + " rollout restart deployment/control-plane-app`.",
	}
	return r, true, nil
}

// secretCommand is the kubectl command that creates the Secret with these
// keys, or adds them to the one that is there, with a <KEY> placeholder for
// each value.
func secretCommand(ns, name string, keys []string, create bool) string {
	if create {
		cmd := fmt.Sprintf("kubectl -n %s create secret generic %s", ns, name)
		for _, k := range keys {
			cmd += fmt.Sprintf(" --from-literal=%s='<%s>'", k, k)
		}
		return cmd
	}
	var pairs []string
	for _, k := range keys {
		key, _ := json.Marshal(k) // a string always marshals
		pairs = append(pairs, fmt.Sprintf(`%s:"<%s>"`, key, k))
	}
	return fmt.Sprintf(`kubectl -n %s patch secret %s --type merge -p '{"stringData":{%s}}'`, ns, name, strings.Join(pairs, ","))
}
