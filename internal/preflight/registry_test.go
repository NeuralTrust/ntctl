package preflight

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/NeuralTrust/ntctl/internal/probe"
)

func denied(image string) error {
	return fmt.Errorf("%w: %s: ErrImagePull 401 Unauthorized", probe.ErrPullDenied, image)
}

func TestRegistry(t *testing.T) {
	const ours, mirror = probe.DefaultRegistry + "/ntctl:v1.0.0", "registry.example.com/nt/ntctl:v1.0.0"
	for _, c := range []struct {
		name string
		spec probe.PodSpec
		want []string
		not  []string
	}{
		{"NeuralTrust's registry, key Secret", probe.PodSpec{Image: ours, PullSecrets: []string{"gcr-secret"}},
			[]string{"Secret gcr-secret", "ask NeuralTrust"}, []string{"mirror", "identity"}},
		{"a mirror, the customer's Secrets", probe.PodSpec{Image: mirror, PullSecrets: []string{"harbor", "backup"}},
			[]string{"Secrets harbor, backup", "mirrored"}, []string{"ask NeuralTrust"}},
		{"a mirror, the nodes' identity", probe.PodSpec{Image: mirror},
			[]string{"nodes' own identity", "mirrored", "global.imagePullSecrets"}, []string{"(Secret", "ask NeuralTrust"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, ok := Registry(c.spec, denied(c.spec.Image))
			if !ok || r.Severity != Warn || r.Code != RegistryCode {
				t.Fatalf("got %v %+v", ok, r)
			}
			text := strings.Join(append([]string{r.Message, r.Fix}, r.Detail...), "\n")
			for _, w := range append(c.want, c.spec.Image, "401 Unauthorized") {
				if !strings.Contains(text, w) {
					t.Errorf("no %q in:\n%s", w, text)
				}
			}
			for _, n := range c.not {
				if strings.Contains(text, n) {
					t.Errorf("%q in:\n%s", n, text)
				}
			}
		})
	}
}

// Only a refusal says something about the credentials.
func TestRegistrySaysNothingOtherwise(t *testing.T) {
	for _, err := range []error{nil, errors.New("pods is forbidden"), probe.ErrNoImage, probe.ErrImageMissing} {
		if r, ok := Registry(probe.PodSpec{Image: "r/ntctl:v1.0.0"}, err); ok {
			t.Errorf("%v: %+v", err, r)
		}
	}
}

func TestNotRunBecauseThePullFailed(t *testing.T) {
	missing := fmt.Errorf("%w: img: not found", probe.ErrImageMissing)
	if r := Egress(nil, nil, nil, missing); r.Severity != Warn || !strings.Contains(r.Fix, "Mirror ntctl's image") {
		t.Errorf("image missing: %+v", r)
	}
	for _, r := range []Result{Egress(nil, nil, nil, denied("img")), Datastores(nil, nil, denied("img"))} {
		if r.Severity != Warn || strings.Contains(r.Fix, "Mirror") || !strings.Contains(r.Fix, "registry") {
			t.Errorf("refused: %+v", r)
		}
	}
}
