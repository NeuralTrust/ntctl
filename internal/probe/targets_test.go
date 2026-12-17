package probe

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

func TestAddDatastores(t *testing.T) {
	ds := []manifest.Datastore{
		{Kind: "postgres", Host: manifest.Value{Literal: "pg.example.com"}, User: manifest.Value{Literal: "nt"},
			Password: manifest.Value{Secret: "external-postgresql", Key: "POSTGRES_PASSWORD"}, By: []string{"Deployment/a"}},
		{Kind: "redis", Host: manifest.Value{Secret: "external-redis", Key: "REDIS_HOST"},
			Password: manifest.Value{Secret: "external-redis", Key: "REDIS_PASSWORD"},
			TLS:      manifest.Value{Literal: "true"}, CA: manifest.Value{Secret: "redis-ca", Key: "ca.pem"}},
		// Its password Secret is the release's own, not created yet.
		{Kind: "postgres", Host: manifest.Value{Literal: "pg.example.com"}, User: manifest.Value{Literal: "console"},
			Password: manifest.Value{Secret: "postgresql-secrets", Key: "POSTGRES_PASSWORD"}},
		// Its host lives only in a Secret that is not there.
		{Kind: "redis", Host: manifest.Value{Secret: "missing", Key: "REDIS_HOST"}},
		// Its CA Secret is not there.
		{Kind: "redis", Host: manifest.Value{Literal: "redis.example.com"}, CA: manifest.Value{Secret: "missing-ca", Key: "ca.pem"}},
	}
	present := map[string]bool{"external-postgresql": true, "external-redis": true, "redis-ca": true}
	var s PodSpec
	skipped := s.AddDatastores(ds, func(name string) bool { return present[name] })

	if len(s.Datastores) != 3 || len(skipped) != 2 {
		t.Fatalf("datastores %+v skipped %v", s.Datastores, skipped)
	}
	if !strings.Contains(skipped[0], "Secret missing,") && !strings.Contains(skipped[0], "the Secret missing") {
		t.Errorf("skipped: %v", skipped)
	}
	if !strings.Contains(skipped[1], "missing-ca") {
		t.Errorf("skipped: %v", skipped)
	}
	pg, rd, console := s.Datastores[0], s.Datastores[1], s.Datastores[2]
	if pg.Host.Value != "pg.example.com" || pg.Password.Env == "" || pg.Credential != "Secret external-postgresql, key POSTGRES_PASSWORD" {
		t.Errorf("pg: %+v", pg)
	}
	if rd.Host.Env == "" || rd.TLS.Value != "true" || rd.CAFile == "" {
		t.Errorf("redis: %+v", rd)
	}
	if console.Password.Env != "" || !strings.Contains(console.SkipLogin, "postgresql-secrets") {
		t.Errorf("a password whose Secret is not there yet is not tried: %+v", console)
	}

	// Every reference is optional, so a missing key never stops the pod.
	byName := map[string]bool{}
	for _, e := range s.Env {
		ref := e.ValueFrom.SecretKeyRef
		if ref == nil || ref.Optional == nil || !*ref.Optional {
			t.Errorf("%s is not an optional Secret reference: %+v", e.Name, e.ValueFrom)
		}
		byName[e.Name] = true
	}
	if !byName[pg.Password.Env] || !byName[rd.Host.Env] || !byName[rd.Password.Env] {
		t.Errorf("env %v", s.Env)
	}

	s.Image = "registry.example.com/ntctl:v1.0.0"
	pod := podFor(s, time.Minute)
	c := pod.Spec.Containers[0]
	i := slices.Index(c.Args, "--datastores")
	if i < 0 {
		t.Fatalf("args %v", c.Args)
	}
	var back []Target
	if err := json.Unmarshal([]byte(c.Args[i+1]), &back); err != nil || len(back) != 3 {
		t.Fatalf("--datastores %q: %v", c.Args[i+1], err)
	}
	if len(pod.Spec.Volumes) != 1 || pod.Spec.Volumes[0].Secret.SecretName != "redis-ca" || len(c.VolumeMounts) != 1 ||
		!strings.HasPrefix(rd.CAFile, c.VolumeMounts[0].MountPath+"/") {
		t.Errorf("CA volume: %+v %+v", pod.Spec.Volumes, c.VolumeMounts)
	}
}
