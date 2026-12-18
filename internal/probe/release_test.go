package probe

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/NeuralTrust/ntctl/internal/manifest"
)

// hookRelease is a cut-down render as the chart's preflight hook passes it.
const hookRelease = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: gateway
spec:
  template:
    spec:
      containers:
      - name: gateway
        env:
        - name: CONFIG_SYNC_GRPC_ENDPOINT
          value: configsync.example.com:443
        - name: POSTGRES_HOST
          value: pg.example.com
        - name: POSTGRES_USER
          value: nt
        - name: POSTGRES_PORT
          valueFrom:
            secretKeyRef: {name: external-postgresql, key: POSTGRES_PORT, optional: true}
        - name: POSTGRES_PASSWORD
          valueFrom:
            secretKeyRef: {name: external-postgresql, key: POSTGRES_PASSWORD}
        - name: REDIS_TLS_CA_FILE
          value: /etc/redis-ca/ca.pem
        envFrom:
        - secretRef: {name: external-redis}
        volumeMounts:
        - {name: redis-ca, mountPath: /etc/redis-ca}
      volumes:
      - name: redis-ca
        secret:
          secretName: redis-ca
          items: [{key: bundle.pem, path: ca.pem}]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: console
spec:
  template:
    spec:
      containers:
      - name: console
        env:
        - name: POSTGRES_HOST
          value: console-pg.example.com
        - name: POSTGRES_PASSWORD
          valueFrom:
            secretKeyRef: {name: console-postgresql, key: POSTGRES_PASSWORD}
`

func TestFromRelease(t *testing.T) {
	dir := t.TempDir()
	write := func(secret, key, v string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, secret), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, secret, key), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// POSTGRES_PORT is optional and not in the Secret; console-postgresql
	// is not in the namespace yet, so nothing of it is mounted.
	write("external-postgresql", "POSTGRES_PASSWORD", "pg-secret")
	write("external-redis", "REDIS_HOST", "redis.example.com")
	write("external-redis", "REDIS_PASSWORD", "redis-secret")
	write("external-redis", "REDIS_TLS", "true")
	write("external-redis", "..data", "not a key")
	write("redis-ca", "bundle.pem", "PEM")

	objs, err := manifest.Parse(hookRelease)
	if err != nil {
		t.Fatal(err)
	}
	p, err := FromRelease(objs, dir)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(p.Addrs, []string{"configsync.example.com:443"}) {
		t.Errorf("addrs: %v", p.Addrs)
	}
	if len(p.Datastores) != 3 || len(p.Skipped) != 0 {
		t.Fatalf("datastores %+v skipped %v", p.Datastores, p.Skipped)
	}
	byHost := map[string]Target{}
	for _, d := range p.Datastores {
		host := d.Host.Value
		if d.Host.Env != "" {
			host = p.Getenv(d.Host.Env)
		}
		byHost[host] = d
	}

	pg := byHost["pg.example.com"]
	if got := p.Getenv(pg.Password.Env); got != "pg-secret" {
		t.Errorf("postgres password reads %q", got)
	}
	if secret, key := p.Source(pg.Password.Env); secret != "external-postgresql" || key != "POSTGRES_PASSWORD" {
		t.Errorf("postgres password from %s/%s", secret, key)
	}
	if pg.Port.Env == "" || p.Getenv(pg.Port.Env) != "" {
		t.Errorf("a key missing from its Secret reads as unset: %+v", pg.Port)
	}

	rd, ok := byHost["redis.example.com"]
	if !ok {
		t.Fatalf("no Redis read from the envFrom Secret: %+v", p.Datastores)
	}
	if p.Getenv(rd.Password.Env) != "redis-secret" || p.Getenv(rd.TLS.Env) != "true" {
		t.Errorf("redis: %+v", rd)
	}
	if want := filepath.Join(dir, "redis-ca", "bundle.pem"); rd.CAFile != want {
		t.Errorf("redis CA file %q, want %q where the hook mounts it", rd.CAFile, want)
	}

	console := byHost["console-pg.example.com"]
	if console.Password.Env != "" || !strings.Contains(console.SkipLogin, "console-postgresql") {
		t.Errorf("a password whose Secret is not there yet is not tried: %+v", console)
	}
}

func TestFromReleaseUnreadableKey(t *testing.T) {
	dir := t.TempDir()
	// A folder where the key's file should be cannot be read as a value.
	if err := os.MkdirAll(filepath.Join(dir, "external-postgresql", "POSTGRES_PASSWORD"), 0o750); err != nil {
		t.Fatal(err)
	}
	objs, err := manifest.Parse(hookRelease)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FromRelease(objs, dir); err == nil || !strings.Contains(err.Error(), "external-postgresql") {
		t.Errorf("err = %v", err)
	}
}

func TestFromReleaseKeyOutsideTheMount(t *testing.T) {
	objs, err := manifest.Parse(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: gateway
spec:
  template:
    spec:
      containers:
      - name: gateway
        env:
        - name: POSTGRES_HOST
          value: pg.example.com
        - name: POSTGRES_PASSWORD
          valueFrom:
            secretKeyRef: {name: external-postgresql, key: ../../escape}
`)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "external-postgresql"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "external-postgresql", "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FromRelease(objs, dir); err == nil || !strings.Contains(err.Error(), "not a Secret key name") {
		t.Errorf("err = %v", err)
	}
}
