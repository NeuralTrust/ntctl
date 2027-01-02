package preflight

import (
	"errors"
	"strings"

	"github.com/NeuralTrust/ntctl/internal/probe"
)

// RegistryCode is the code for a registry that refuses the cluster.
const RegistryCode = "NT-PF-016"

// Registry reads the probe pod's own image pull: the pod pulls ntctl's image
// from the registry, and with the credentials, the platform's images use. It
// returns a warning when the registry refused them, and false otherwise. Any
// other outcome says nothing about the credentials, a pull that worked
// included: the node may have had the image.
func Registry(spec probe.PodSpec, err error) (Result, bool) {
	if !errors.Is(err, probe.ErrPullDenied) {
		return Result{}, false
	}
	r := Result{Code: RegistryCode, Check: "registry", Severity: Warn, Detail: []string{err.Error()}}
	ours := strings.HasPrefix(spec.Image, probe.DefaultRegistry+"/")
	with, fix := "", ""
	switch n := len(spec.PullSecrets); {
	case n == 0:
		with = "the nodes' own identity"
		fix = "Let the nodes' identity read the registry, or name a pull Secret in global.imagePullSecrets."
	case n == 1:
		with = "Secret " + spec.PullSecrets[0]
	default:
		with = "Secrets " + strings.Join(spec.PullSecrets, ", ")
	}
	if fix == "" {
		fix = "Check that the credentials in it are current and may read the registry."
		if ours {
			fix += " If the key is NeuralTrust's, ask NeuralTrust for a new one."
		}
	}
	if !ours {
		fix += " Some registries answer the same for an image they do not have: check that " + spec.Image + " is mirrored."
	}
	r.Message = "the registry refused the cluster's credentials (" + with + "); the platform's images may not pull either, and their pods would stay in ImagePullBackOff"
	r.Fix = fix
	return r, true
}
