package probe

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

// dsMount is where datastore CA bundles are mounted, one folder each.
const dsMount = "/etc/ntctl/datastore"

// AddDatastores adds the datastores to the probe pod: each setting that comes
// from a Secret becomes an optional secretKeyRef the probe reads, so no
// credential passes through ntctl or the pod spec. exists says whether a
// Secret is in the namespace; settings from one that is not fall back to what
// the render knows, and a missing password means the login is not tried.
// The datastores left out, and why, are returned.
func (s *PodSpec) AddDatastores(ds []manifest.Datastore, exists func(secret string) bool) (skipped []string) {
	for i, d := range ds {
		t := Target{Kind: d.Kind, By: d.By}
		var env []corev1.EnvVar
		setting := func(v manifest.Value, field string) Setting {
			st := Setting{Value: v.Literal}
			if v.Secret == "" || !exists(v.Secret) {
				return st
			}
			st.Env = fmt.Sprintf("NTCTL_DS%d_%s", i, field)
			optional := true
			env = append(env, corev1.EnvVar{Name: st.Env, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: v.Secret}, Key: v.Key, Optional: &optional,
			}}})
			return st
		}
		t.Host = setting(d.Host, "HOST")
		if t.Host.Value == "" && t.Host.Env == "" {
			skipped = append(skipped, fmt.Sprintf("%s: its host comes from the Secret %s, which is not in the namespace yet", d.Name(), d.Host.Secret))
			continue
		}
		t.Port, t.User = setting(d.Port, "PORT"), setting(d.User, "USER")
		t.Database, t.SSLMode, t.Login = setting(d.Database, "DATABASE"), setting(d.SSLMode, "SSLMODE"), setting(d.Login, "LOGIN")
		t.TLS, t.Insecure = setting(d.TLS, "TLS"), setting(d.Insecure, "INSECURE")
		switch p := d.Password; {
		case p.Secret != "" && !exists(p.Secret):
			t.SkipLogin = "its password comes from the Secret " + p.Secret + ", which is not in the namespace yet"
		case p.Secret != "":
			t.Password = setting(p, "PASSWORD")
			t.Credential = p.Describe()
		}
		if ca := d.CA; ca.Secret != "" {
			if !exists(ca.Secret) {
				skipped = append(skipped, fmt.Sprintf("%s: its CA bundle comes from the Secret %s, which is not in the namespace yet", d.Name(), ca.Secret))
				continue
			}
			vol := fmt.Sprintf("ds%d-ca", i)
			dir := fmt.Sprintf("%s/%d", dsMount, i)
			s.Volumes = append(s.Volumes, corev1.Volume{Name: vol, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName: ca.Secret, Items: []corev1.KeyToPath{{Key: ca.Key, Path: "ca.pem"}},
			}}})
			s.Mounts = append(s.Mounts, corev1.VolumeMount{Name: vol, MountPath: dir, ReadOnly: true})
			t.CAFile = dir + "/ca.pem"
		}
		s.Env = append(s.Env, env...)
		s.Datastores = append(s.Datastores, t)
	}
	return skipped
}
