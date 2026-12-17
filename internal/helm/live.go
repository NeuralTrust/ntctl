package helm

import (
	"bytes"

	"helm.sh/helm/v4/pkg/action"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"

	"github.com/NeuralTrust/ntctl/internal/diff"
	"github.com/NeuralTrust/ntctl/internal/manifest"
)

// Live returns a lookup that reads objects from the cluster with Helm's own
// client, so it resolves every kind the release renders as Helm does. An
// object whose kind the cluster does not serve, or that cannot be read, is
// reported as unknown.
func Live(cfg *action.Configuration) diff.Lookup {
	return func(o manifest.Object) (manifest.Object, bool) {
		if cfg == nil || cfg.KubeClient == nil {
			return nil, false
		}
		doc, err := yaml.Marshal(map[string]any(o))
		if err != nil {
			return nil, false
		}
		infos, err := cfg.KubeClient.Build(bytes.NewReader(doc), false)
		if err != nil || len(infos) != 1 {
			return nil, false
		}
		info := infos[0]
		if err := info.Get(); err != nil {
			if apierrors.IsNotFound(err) {
				return nil, true
			}
			return nil, false
		}
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(info.Object)
		if err != nil {
			return nil, false
		}
		return manifest.Object(m), true
	}
}
