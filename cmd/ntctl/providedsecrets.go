package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/NeuralTrust/ntctl/internal/generator"
)

// suppliedSecrets reads --secret NAME/KEY=VALUE, where @path is a file's
// content, without the newline at its end. Errors leave the value out: it may be a credential.
func suppliedSecrets(args []string, read func(string) ([]byte, error)) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	for _, a := range args {
		ref, value, _ := strings.Cut(a, "=")
		name, key, _ := strings.Cut(ref, "/")
		if name == "" || key == "" || value == "" {
			return nil, fmt.Errorf("--secret takes NAME/KEY=VALUE, or NAME/KEY=@file; check the one that starts with %q", ref)
		}
		if path, ok := strings.CutPrefix(value, "@"); ok {
			b, err := read(path)
			if err != nil {
				return nil, fmt.Errorf("--secret %s: %w", ref, err)
			}
			value = strings.TrimRight(string(b), "\r\n")
		}
		if out[name] == nil {
			out[name] = map[string]string{}
		}
		out[name][key] = value
	}
	return out, nil
}

// printProvided writes every Secret with its values, and returns an error
// that names the keys only the operator can supply.
func printProvided(out io.Writer, p *generator.Provided, ns, format string) error {
	if format != "json" {
		for _, l := range providedNotes(p) {
			fmt.Fprintf(out, "# %s\n", l)
		}
	}
	if err := writeSecrets(out, p.Secrets, ns, format); err != nil {
		return err
	}
	return stillNeeded(p)
}

// createProvided creates the Secrets the namespace lacks and adds missing
// keys to the ones it has. They are the operator's: they carry none of the
// generator's metadata, and no value already there changes.
func createProvided(ctx context.Context, out io.Writer, cs kubernetes.Interface, ns string, p *generator.Provided) error {
	for _, s := range p.Secrets {
		if len(s.Missing) > 0 {
			continue
		}
		if s.Owner == generator.Absent {
			obj := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: s.Name, Namespace: ns, Labels: map[string]string{"app.kubernetes.io/part-of": "neuraltrust-platform"}},
				Type:       s.Type, Data: map[string][]byte{},
			}
			for k, v := range s.Data {
				obj.Data[k] = []byte(v)
			}
			if _, err := cs.CoreV1().Secrets(ns).Create(ctx, obj, metav1.CreateOptions{}); err != nil {
				return fmt.Errorf("creating Secret %s: %w", s.Name, err)
			}
			fmt.Fprintf(out, "Secret %s: created with %d keys\n", s.Name, len(s.Data))
			continue
		}
		added, err := addKeys(ctx, cs, ns, s)
		if err != nil {
			return err
		}
		if len(added) > 0 {
			fmt.Fprintf(out, "Secret %s: added %s\n", s.Name, strings.Join(added, ", "))
		} else {
			fmt.Fprintf(out, "Secret %s: unchanged\n", s.Name)
		}
	}
	for _, l := range providedNotes(p) {
		fmt.Fprintln(out, l)
	}
	return stillNeeded(p)
}

func providedNotes(p *generator.Provided) []string {
	var out []string
	if len(p.Optional) > 0 {
		out = append(out, "Only if you use the integration: "+strings.Join(p.Optional, ", "))
	}
	if len(p.NotIncluded) > 0 {
		out = append(out, "Not included: "+strings.Join(p.NotIncluded, ", ")+" (pull Secrets, CA bundles and certificates the install names)")
	}
	return out
}

func stillNeeded(p *generator.Provided) error {
	var problems []string
	for _, s := range p.Secrets {
		if len(s.Missing) > 0 {
			problems = append(problems, fmt.Sprintf("Secret %s holds an incomplete certificate (no %s); complete it, or delete it and run this again", s.Name, strings.Join(s.Missing, ", ")))
		}
	}
	if len(p.Yours) > 0 {
		problems = append(problems, "only you can supply "+strings.Join(p.Yours, ", ")+"; create them, or pass each one, such as --secret "+p.Yours[0]+"=@file")
	}
	if len(problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(problems, "; "))
}
