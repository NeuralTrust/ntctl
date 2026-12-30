package probe

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

// SecretsDir is where the chart's preflight hook mounts the Secret keys the
// release's workloads read their datastore settings from, one folder per
// Secret: <dir>/<secret>/<key>.
const SecretsDir = "/etc/ntctl/secrets" // #nosec G101 -- a mount path, not a credential

// Plan is what the probe checks for a release: the addresses it dials outside
// the cluster and the datastores it logs in to, with the values their
// Secret-sourced settings read (Getenv) and the datastores left out.
type Plan struct {
	Addrs []string
	// SupportAddrs are the ones in Addrs that only support telemetry uses.
	SupportAddrs []string
	Datastores   []Target
	Skipped      []string
	env          map[string]string
	sources      map[string][2]string
}

// Getenv returns the value a target's Env setting reads.
func (p Plan) Getenv(name string) string { return p.env[name] }

// Source names the Secret and key a target's Env setting reads.
func (p Plan) Source(name string) (secret, key string) {
	s := p.sources[name]
	return s[0], s[1]
}

// FromRelease plans the checks for a release's rendered objects as `ntctl
// preflight` does, reading the Secrets the workloads use from files under
// secretsDir instead of the cluster. The chart's preflight hook mounts each
// key the workloads read, optionally, so a Secret with no file is one that is
// not in the namespace yet, and a missing key reads as unset, as it does for
// the workloads. The hook does not pass the console's email settings, so email
// is not checked here.
func FromRelease(objs []manifest.Object, secretsDir string) (Plan, error) {
	keys := func(secret string) []string { return mountedKeys(secretsDir, secret) }
	exists := func(secret string) bool { return len(keys(secret)) > 0 }
	var spec PodSpec
	skipped := spec.AddDatastores(manifest.Datastores(objs, keys), exists)
	needs := manifest.Analyse(objs)
	p := Plan{Addrs: needs.Egress, SupportAddrs: needs.SupportEgress, Skipped: skipped, env: map[string]string{}, sources: map[string][2]string{}}
	for _, e := range spec.Env {
		ref := e.ValueFrom
		if ref == nil || ref.SecretKeyRef == nil {
			continue
		}
		p.sources[e.Name] = [2]string{ref.SecretKeyRef.Name, ref.SecretKeyRef.Key}
		v, err := readKey(secretsDir, ref.SecretKeyRef.Name, ref.SecretKeyRef.Key)
		if err != nil {
			return Plan{}, err
		}
		p.env[e.Name] = v
	}
	// A CA bundle is read where the hook mounts its Secret key, not where the
	// probe pod would mount it.
	cas := map[string]string{}
	for _, v := range spec.Volumes {
		if v.Secret == nil || len(v.Secret.Items) == 0 {
			continue
		}
		if !secretFile(v.Secret.SecretName, v.Secret.Items[0].Key) {
			return Plan{}, fmt.Errorf("mounted Secret %q, key %q: not a Secret key name", v.Secret.SecretName, v.Secret.Items[0].Key)
		}
		for _, m := range spec.Mounts {
			if m.Name == v.Name {
				cas[m.MountPath] = filepath.Join(secretsDir, v.Secret.SecretName, v.Secret.Items[0].Key)
			}
		}
	}
	for _, t := range spec.Datastores {
		if t.CAFile != "" {
			t.CAFile = cas[filepath.Dir(t.CAFile)]
		}
		p.Datastores = append(p.Datastores, t)
	}
	return p, nil
}

// readKey reads a Secret key the hook mounts, "" when it is not there. The
// names come from the rendered release, so the read stays inside dir.
func readKey(dir, secret, key string) (string, error) {
	if !secretFile(secret, key) {
		return "", fmt.Errorf("mounted Secret %q, key %q: not a Secret key name", secret, key)
	}
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading the mounted Secrets: %w", err)
	}
	defer func() { _ = root.Close() }()
	b, err := root.ReadFile(secret + "/" + key)
	switch {
	case err == nil:
		return string(b), nil
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	default:
		return "", fmt.Errorf("reading Secret %s, key %s: %w", secret, key, err)
	}
}

// secretFile reports whether a Secret name and key make one file under the
// mount folder, as names Kubernetes accepts always do.
func secretFile(secret, key string) bool {
	return secret != "" && key != "" && !strings.ContainsAny(secret+key, `/\`) &&
		filepath.IsLocal(secret) && filepath.IsLocal(key)
}

// mountedKeys lists the keys of a Secret volume: the files in its folder,
// without the ..data links Kubernetes adds.
func mountedKeys(dir, secret string) []string {
	entries, err := os.ReadDir(filepath.Join(dir, secret))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "..") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}
