package manifest

import (
	"reflect"
	"strings"
	"testing"
)

// hybridDatastores is shaped like the chart's hybrid render on an external
// PostgreSQL and Redis: connection settings in the rendered
// postgresql-secrets, the password in an operator Secret, and Redis loaded
// whole from an operator Secret.
const hybridDatastores = `
apiVersion: v1
kind: Secret
metadata: {name: postgresql-secrets}
data:
  POSTGRES_HOST: cGcuZXhhbXBsZS5jb20=
  POSTGRES_PORT: NTQzMg==
  POSTGRES_USER: bnQ=
  POSTGRES_DB: bnRkYg==
  POSTGRES_SSLMODE: cmVxdWlyZQ==
  POSTGRES_LOGIN: ZGVmYXVsdA==
---
apiVersion: v1
kind: ConfigMap
metadata: {name: agentgateway-env-vars}
data: {REDIS_DB: "0"}
---
apiVersion: v1
kind: Service
metadata: {name: redis}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: agentgateway-proxy}
spec:
  template:
    spec:
      containers:
        - name: proxy
          image: registry.example.com/agentgateway:v1.7.0
          envFrom:
            - configMapRef: {name: agentgateway-env-vars}
            - secretRef: {name: agentgateway-secrets}
            - secretRef: {name: external-redis}
          env:
            - {name: DB_HOST, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_HOST}}}
            - {name: DB_PORT, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_PORT}}}
            - {name: DB_USER, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_USER}}}
            - {name: DB_NAME, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_DB}}}
            - {name: DB_SSL_MODE, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_SSLMODE}}}
            - {name: POSTGRES_LOGIN, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_LOGIN}}}
            - {name: DB_PASSWORD, valueFrom: {secretKeyRef: {name: external-postgresql, key: POSTGRES_PASSWORD}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: trustguard-data-plane}
spec:
  template:
    spec:
      containers:
        - name: data-plane
          image: registry.example.com/trustguard:v1.13.1
          envFrom:
            - secretRef: {name: external-redis}
          env:
            - {name: DB_HOST, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_HOST}}}
            - {name: DB_PORT, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_PORT}}}
            - {name: DB_USER, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_USER}}}
            - {name: DB_NAME, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_DB}}}
            - {name: DB_SSL_MODE, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_SSLMODE}}}
            - {name: POSTGRES_LOGIN, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_LOGIN}}}
            - {name: DB_PASSWORD, valueFrom: {secretKeyRef: {name: external-postgresql, key: POSTGRES_PASSWORD}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: dataagent}
spec:
  template:
    spec:
      containers:
        - name: dataagent
          image: registry.example.com/dataagent:v0.10.0
          envFrom:
            - secretRef: {name: dataagent-secrets}
          env:
            - {name: POSTGRES_HOST, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_HOST}}}
            - {name: POSTGRES_PORT, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_PORT}}}
            - {name: POSTGRES_USER, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_USER}}}
            - {name: POSTGRES_DB, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_DB}}}
            - {name: POSTGRES_SSLMODE, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_SSLMODE}}}
            - {name: POSTGRES_LOGIN, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_LOGIN}}}
            - {name: POSTGRES_PASSWORD, valueFrom: {secretKeyRef: {name: external-postgresql, key: POSTGRES_PASSWORD}}}
`

// liveKeys is what the namespace holds: external-redis as ntctl writes it,
// and an app Secret whose keys are not datastore settings.
func liveKeys(s string) []string {
	switch s {
	case "external-redis":
		return []string{"REDIS_HOST", "REDIS_PASSWORD", "REDIS_PORT", "REDIS_TLS", "REDIS_URL", "REDIS_USERNAME"}
	case "agentgateway-secrets", "dataagent-secrets":
		return []string{"SERVER_SECRET_KEY", "STS_SIGNING_KEY"}
	}
	return nil
}

func parse(t *testing.T, s string) []Object {
	t.Helper()
	objs, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return objs
}

func TestDatastoresHybrid(t *testing.T) {
	ds := Datastores(parse(t, hybridDatastores), liveKeys)
	if len(ds) != 3 {
		t.Fatalf("want one PostgreSQL and two Redis (TrustGate and TrustGuard read TLS differently), got %d: %+v", len(ds), ds)
	}
	pg := ds[0]
	want := Datastore{Kind: "postgres",
		Host: Value{Literal: "pg.example.com"}, Port: Value{Literal: "5432"}, User: Value{Literal: "nt"},
		Password: Value{Secret: "external-postgresql", Key: "POSTGRES_PASSWORD"},
		Database: Value{Literal: "ntdb"}, SSLMode: Value{Literal: "require"}, Login: Value{Literal: "default"},
		By: []string{"Deployment/agentgateway-proxy", "Deployment/trustguard-data-plane", "Deployment/dataagent"}}
	if !reflect.DeepEqual(pg, want) {
		t.Errorf("PostgreSQL:\n got %+v\nwant %+v", pg, want)
	}
	if got := pg.Name(); got != "PostgreSQL nt@pg.example.com:5432/ntdb" {
		t.Errorf("name %q", got)
	}

	gate, guard := ds[1], ds[2]
	if gate.Host != (Value{Secret: "external-redis", Key: "REDIS_HOST"}) || gate.Password != (Value{Secret: "external-redis", Key: "REDIS_PASSWORD"}) {
		t.Errorf("Redis settings come from external-redis: %+v", gate)
	}
	// TrustGate reads REDIS_TLS_ENABLED, which the Secret does not hold:
	// it connects in plaintext, and the check must too.
	if gate.TLS.Set() || !reflect.DeepEqual(gate.By, []string{"Deployment/agentgateway-proxy"}) {
		t.Errorf("TrustGate's Redis: %+v", gate)
	}
	if guard.TLS != (Value{Secret: "external-redis", Key: "REDIS_TLS"}) || !reflect.DeepEqual(guard.By, []string{"Deployment/trustguard-data-plane"}) {
		t.Errorf("TrustGuard's Redis: %+v", guard)
	}
	if got := gate.Secrets(); !reflect.DeepEqual(got, []string{"external-redis"}) {
		t.Errorf("Secrets() = %v", got)
	}
}

func TestDatastoresUnknownSecretsSetNothing(t *testing.T) {
	// Without the namespace's keys, a Secret loaded whole sets nothing: the
	// Redis that lives only there is not found, and app Secrets never
	// invent one.
	ds := Datastores(parse(t, hybridDatastores), nil)
	if len(ds) != 1 || ds[0].Kind != "postgres" {
		t.Fatalf("got %+v", ds)
	}
}

func TestDatastoresExternal(t *testing.T) {
	const external = `
apiVersion: v1
kind: ConfigMap
metadata: {name: trustguard-env-vars}
data:
  DB_HOST: postgres.example.com
  DB_PORT: "5432"
  DB_USER: trustguard
  DB_NAME: trustguard
  DB_SSL_MODE: require
  POSTGRES_LOGIN: gcp
  REDIS_HOST: redis.example.com
  REDIS_PORT: "6379"
  REDIS_TLS: "true"
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: trustguard-control-plane}
spec:
  template:
    spec:
      volumes:
        - name: redis-ca
          secret: {secretName: redis-ca, items: [{key: ca.pem, path: ca.pem}]}
      containers:
        - name: control-plane
          image: registry.example.com/trustguard:v1.13.1
          volumeMounts: [{name: redis-ca, mountPath: /etc/neuraltrust/redis-ca, readOnly: true}]
          envFrom:
            - configMapRef: {name: trustguard-env-vars}
            - secretRef: {name: trustguard-secrets}
          env:
            - {name: DB_PASSWORD, valueFrom: {secretKeyRef: {name: external-postgresql, key: TRUSTGUARD}}}
            - {name: REDIS_PASSWORD, valueFrom: {secretKeyRef: {name: external-redis, key: REDIS_PASSWORD}}}
            - {name: REDIS_LOGIN, value: gcp}
            - {name: REDIS_TLS_CA_FILE, value: /etc/neuraltrust/redis-ca/ca.pem}
            - {name: POD_IP, valueFrom: {fieldRef: {fieldPath: status.podIP}}}
`
	ds := Datastores(parse(t, external), liveKeys)
	if len(ds) != 2 {
		t.Fatalf("got %+v", ds)
	}
	pg, rd := ds[0], ds[1]
	if pg.Login.Literal != "gcp" || pg.Password != (Value{Secret: "external-postgresql", Key: "TRUSTGUARD"}) || pg.Database.Literal != "trustguard" {
		t.Errorf("PostgreSQL: %+v", pg)
	}
	if rd.TLS.Literal != "true" || rd.Login.Literal != "gcp" || rd.CA != (Value{Secret: "redis-ca", Key: "ca.pem"}) || rd.Host.Literal != "redis.example.com" {
		t.Errorf("Redis: %+v", rd)
	}
}

func TestDatastoresSkipsTheReleasesOwn(t *testing.T) {
	const own = `
apiVersion: v1
kind: Service
metadata: {name: control-plane-postgresql}
---
apiVersion: v1
kind: Secret
metadata: {name: postgresql-secrets}
stringData:
  POSTGRES_HOST: control-plane-postgresql.neuraltrust.svc.cluster.local
  POSTGRES_PASSWORD: chart-generated
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
spec:
  template:
    spec:
      containers:
        - name: app
          image: registry.example.com/app:1
          envFrom: [{secretRef: {name: postgresql-secrets}}]
        - name: other
          image: registry.example.com/other:1
          env:
            - {name: DB_HOST, value: db.other-namespace.svc.cluster.local}
            - {name: DB_PASSWORD, valueFrom: {secretKeyRef: {name: postgresql-secrets, key: POSTGRES_PASSWORD}}}
`
	ds := Datastores(parse(t, own), nil)
	if len(ds) != 1 || ds[0].Host.Literal != "db.other-namespace.svc.cluster.local" {
		t.Fatalf("only the database the release does not run is checked: %+v", ds)
	}
	// A password the release renders is still read from its Secret, never
	// carried as a literal.
	if ds[0].Password != (Value{Secret: "postgresql-secrets", Key: "POSTGRES_PASSWORD"}) {
		t.Errorf("password: %+v", ds[0].Password)
	}
	for _, d := range ds {
		for _, v := range d.values() {
			if strings.Contains(v.Literal, "chart-generated") {
				t.Fatalf("a credential became a literal: %+v", d)
			}
		}
	}
}

func TestDatastoresConsoleAuthMode(t *testing.T) {
	const console = `
apiVersion: apps/v1
kind: Deployment
metadata: {name: control-plane-app}
spec:
  template:
    spec:
      containers:
        - name: app
          image: registry.example.com/control-plane-app:1
          env:
            - {name: POSTGRES_HOST, value: postgres.example.com}
            - {name: POSTGRES_DATABASE, value: console}
            - {name: POSTGRES_AUTH_MODE, value: iam}
`
	ds := Datastores(parse(t, console), nil)
	if len(ds) != 1 || ds[0].Login.Literal != "iam" || ds[0].Database.Literal != "console" {
		t.Fatalf("got %+v", ds)
	}
	const password = `
apiVersion: apps/v1
kind: Deployment
metadata: {name: control-plane-app}
spec:
  template:
    spec:
      containers:
        - name: app
          image: registry.example.com/control-plane-app:1
          env:
            - {name: POSTGRES_HOST, value: postgres.example.com}
            - {name: POSTGRES_AUTH_MODE, value: password}
`
	if ds := Datastores(parse(t, password), nil); len(ds) != 1 || ds[0].Login.Set() {
		t.Fatalf("password mode is a password login: %+v", ds)
	}
}

func TestRedisTLSVar(t *testing.T) {
	for image, want := range map[string]string{
		"europe-west1-docker.pkg.dev/p/nt-docker/agentgateway:v1.7.0": "REDIS_TLS_ENABLED",
		"mirror.example.com/agentgateway@sha256:abc":                  "REDIS_TLS_ENABLED",
		"mirror.example.com/trustguard:v1":                            "REDIS_TLS",
		"datacore":                                                    "REDIS_TLS",
	} {
		if got := redisTLSVar(map[string]any{"image": image}); got != want {
			t.Errorf("%s: %s, want %s", image, got, want)
		}
	}
}

// clickhouseDatastores is shaped like the chart's external render on a
// managed ClickHouse: DataCore and AlertEngine on the native port, each with
// its own variable names, the collector on the HTTP endpoint, and the
// watchdog with a user and password but no address.
const clickhouseDatastores = `
apiVersion: v1
kind: ConfigMap
metadata: {name: datacore-env-vars}
data: {CLICKHOUSE_ADDR: "ch.example.com:9440", CLICKHOUSE_DATABASE: default, CLICKHOUSE_TLS: "true"}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: alertengine-env-vars}
data: {CLICKHOUSE_ADDR: "ch.example.com:9440", CLICKHOUSE_DATABASE: default, CLICKHOUSE_USERNAME: nt, CLICKHOUSE_SECURE: "true"}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: datacore}
spec:
  template:
    spec:
      containers:
        - name: datacore
          image: registry.example.com/datacore:v1
          envFrom: [{configMapRef: {name: datacore-env-vars}}]
          env:
            - {name: CLICKHOUSE_USER, value: nt}
            - {name: CLICKHOUSE_PASSWORD, valueFrom: {secretKeyRef: {name: ext-ch, key: password}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: alertengine-api}
spec:
  template:
    spec:
      containers:
        - name: alertengine
          image: registry.example.com/alertengine:v1
          envFrom: [{configMapRef: {name: alertengine-env-vars}}]
          env:
            - {name: CLICKHOUSE_PASSWORD, valueFrom: {secretKeyRef: {name: ext-ch, key: password}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: clickstack-collector}
spec:
  template:
    spec:
      containers:
        - name: collector
          image: registry.example.com/clickstack-otel-collector:v1
          env:
            - {name: CLICKHOUSE_PASSWORD, valueFrom: {secretKeyRef: {name: ext-ch, key: password}}}
            - {name: CLICKHOUSE_ENDPOINT, value: "https://ch.example.com:8443"}
            - {name: CLICKHOUSE_USER, value: nt}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: neuraltrust-watchdog}
spec:
  template:
    spec:
      containers:
        - name: watchdog
          image: registry.example.com/watchdog:v1
          env:
            - {name: CLICKHOUSE_USER, value: nt}
            - {name: CLICKHOUSE_PASSWORD, valueFrom: {secretKeyRef: {name: ext-ch, key: password}}}
`

func TestDatastoresClickHouse(t *testing.T) {
	got := Datastores(parse(t, clickhouseDatastores), nil)
	pw := Value{Secret: "ext-ch", Key: "password"}
	want := []Datastore{
		{Kind: "clickhouse", Host: Value{Literal: "ch.example.com:9440"}, User: Value{Literal: "nt"}, Password: pw, TLS: Value{Literal: "true"},
			By: []string{"Deployment/datacore", "Deployment/alertengine-api"}},
		{Kind: "clickhouse-http", Host: Value{Literal: "https://ch.example.com:8443"}, User: Value{Literal: "nt"}, Password: pw,
			By: []string{"Deployment/clickstack-collector"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	if n := got[0].Name(); n != "ClickHouse nt@ch.example.com:9440" {
		t.Errorf("Name() = %q", n)
	}
	if n := got[1].Name(); n != "ClickHouse HTTP nt@ch.example.com:8443" {
		t.Errorf("Name() = %q", n)
	}
}

// The in-cluster ClickHouse is the release's own Service, on either protocol.
func TestDatastoresSkipsTheReleasesClickHouse(t *testing.T) {
	objs := parse(t, `
apiVersion: v1
kind: Service
metadata: {name: clickhouse}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: datacore}
spec:
  template:
    spec:
      containers:
        - name: datacore
          env:
            - {name: CLICKHOUSE_ADDR, value: "clickhouse:9000"}
            - {name: CLICKHOUSE_ENDPOINT, value: "http://clickhouse.ns.svc.cluster.local:8123"}
`)
	if got := Datastores(objs, nil); len(got) != 0 {
		t.Fatalf("the release's own ClickHouse was listed: %+v", got)
	}
}
