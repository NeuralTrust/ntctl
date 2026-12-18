package manifest

import (
	"encoding/base64"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
)

// Value is one setting a container reads, as the probe pod should read it:
// Literal when the release renders it, or a key of a Secret, which may be one
// the release does not render. Credentials always come as a Secret key, never
// as a Literal.
type Value struct {
	Literal string `json:"value,omitempty"`
	// Secret and Key name where the value comes from at run time. When the
	// key is missing or empty there, Literal applies.
	Secret string `json:"secret,omitempty"`
	Key    string `json:"key,omitempty"`
}

// Set reports whether the value has a source.
func (v Value) Set() bool { return v.Literal != "" || v.Secret != "" }

// Describe says where the value comes from, without the value itself.
func (v Value) Describe() string {
	if v.Secret != "" {
		return "Secret " + v.Secret + ", key " + v.Key
	}
	return ""
}

// Datastore is a PostgreSQL, Redis or ClickHouse the release's workloads
// connect to, as they read it from their environment. Kind is "postgres",
// "redis", "clickhouse" (the native protocol, Host is host:port) or
// "clickhouse-http" (Host is the endpoint URL).
type Datastore struct {
	Kind     string `json:"kind"`
	Host     Value  `json:"host"`
	Port     Value  `json:"port,omitempty"`
	User     Value  `json:"user,omitempty"`
	Password Value  `json:"password,omitempty"`
	// Database and SSLMode are PostgreSQL's.
	Database Value `json:"database,omitempty"`
	SSLMode  Value `json:"sslMode,omitempty"`
	// Login is how the workloads log in: "default" (or empty) for a password;
	// aws, azure or gcp for a cloud IAM token, which only the workloads'
	// identity can mint.
	Login Value `json:"login,omitempty"`
	// TLS is whether to use TLS (Redis and native ClickHouse). Insecure and
	// CA are Redis's: whether to skip verifying the server, and the Secret
	// key holding the CA bundle the workloads trust instead of the system
	// roots.
	TLS      Value `json:"tls,omitempty"`
	Insecure Value `json:"insecure,omitempty"`
	CA       Value `json:"ca,omitempty"`
	// By are the workloads (Kind/name) that connect to it.
	By []string `json:"by,omitempty"`
}

// Name describes the datastore without credentials, for progress lines.
func (d Datastore) Name() string {
	what := map[string]string{"postgres": "PostgreSQL", "redis": "Redis", "clickhouse": "ClickHouse", "clickhouse-http": "ClickHouse HTTP"}[d.Kind]
	host := d.Host.Literal
	if d.Kind == "clickhouse-http" {
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Host
		}
	}
	if d.Host.Secret != "" {
		host = "(host from Secret " + d.Host.Secret + ")"
	}
	if d.Port.Literal != "" && d.Host.Secret == "" {
		host += ":" + d.Port.Literal
	}
	if d.User.Literal != "" && d.Kind != "redis" {
		host = d.User.Literal + "@" + host
	}
	if d.Database.Literal != "" {
		host += "/" + d.Database.Literal
	}
	return what + " " + host
}

// Secrets are the Secrets the datastore's settings come from.
func (d Datastore) Secrets() []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range d.values() {
		if v.Secret != "" && !seen[v.Secret] {
			seen[v.Secret] = true
			out = append(out, v.Secret)
		}
	}
	sort.Strings(out)
	return out
}

func (d Datastore) values() []Value {
	return []Value{d.Host, d.Port, d.User, d.Password, d.Database, d.SSLMode, d.Login, d.TLS, d.Insecure, d.CA}
}

// key identifies a datastore and the identity that logs in to it, so the
// workloads that share both are checked once.
func (d Datastore) key() string {
	var b strings.Builder
	b.WriteString(d.Kind)
	for _, v := range d.values() {
		b.WriteString("|" + v.Literal + "<" + v.Secret + ":" + v.Key)
	}
	return b.String()
}

// family is the set of environment variables a client reads its connection
// from. The chart uses one of these per service.
type family struct {
	kind                                                 string
	host, port, user, password, database, sslMode, login []string
	tls, insecure, caFile                                []string
}

var families = []family{
	// TrustGate, TrustGuard and AlertEngine.
	{kind: "postgres", host: []string{"DB_HOST"}, port: []string{"DB_PORT"}, user: []string{"DB_USER"}, password: []string{"DB_PASSWORD"},
		database: []string{"DB_NAME"}, sslMode: []string{"DB_SSL_MODE"}, login: []string{"POSTGRES_LOGIN"}},
	// DataAgent, DataCore, the console and data-plane-api.
	{kind: "postgres", host: []string{"POSTGRES_HOST"}, port: []string{"POSTGRES_PORT"}, user: []string{"POSTGRES_USER"}, password: []string{"POSTGRES_PASSWORD"},
		database: []string{"POSTGRES_DB", "POSTGRES_DATABASE"}, sslMode: []string{"POSTGRES_SSLMODE", "POSTGRES_SSL"}, login: []string{"POSTGRES_LOGIN"}},
	// TrustGate (REDIS_TLS_ENABLED) and TrustGuard (REDIS_TLS).
	{kind: "redis", host: []string{"REDIS_HOST"}, port: []string{"REDIS_PORT"}, user: []string{"REDIS_USERNAME"}, password: []string{"REDIS_PASSWORD"},
		login: []string{"REDIS_LOGIN"}, tls: []string{"REDIS_TLS_ENABLED", "REDIS_TLS"}, insecure: []string{"REDIS_TLS_INSECURE_VERIFY"}, caFile: []string{"REDIS_TLS_CA_FILE"}},
	// DataCore (CLICKHOUSE_USER, CLICKHOUSE_TLS) and AlertEngine
	// (CLICKHOUSE_USERNAME, CLICKHOUSE_SECURE), on the native protocol. They
	// create their databases themselves, so none is checked.
	{kind: "clickhouse", host: []string{"CLICKHOUSE_ADDR"}, user: []string{"CLICKHOUSE_USER", "CLICKHOUSE_USERNAME"}, password: []string{"CLICKHOUSE_PASSWORD"},
		tls: []string{"CLICKHOUSE_TLS", "CLICKHOUSE_SECURE"}},
	// The ClickStack collector, over HTTP: the endpoint's scheme says TLS.
	{kind: "clickhouse-http", host: []string{"CLICKHOUSE_ENDPOINT"}, user: []string{"CLICKHOUSE_USER"}, password: []string{"CLICKHOUSE_PASSWORD"}},
}

// SecretKeys returns the keys a Secret the release does not render holds in
// the cluster, or nil when it does not exist (yet).
type SecretKeys func(secret string) []string

// Datastores returns the PostgreSQL, Redis and ClickHouse instances the release's
// workloads connect to that the release does not run itself: a host that is
// one of its own Services is left out, since it does not exist before the
// release does. Each comes once per identity that logs in to it. keys says
// which variables a Secret loaded whole (envFrom) that the release does not
// render can set; nil means none.
func Datastores(objs []Object, keys SecretKeys) []Datastore {
	ns := renderedData(objs)
	ns.keys = keys
	services := map[string]bool{}
	for _, o := range objs {
		if o.Kind() == "Service" {
			services[o.Name()] = true
		}
	}
	byKey := map[string]*Datastore{}
	var order []string
	for _, o := range objs {
		if !workloadKinds[o.Kind()] {
			continue
		}
		pod := podSpec(o)
		if pod == nil {
			continue
		}
		by := o.Kind() + "/" + o.Name()
		for _, field := range []string{"initContainers", "containers"} {
			for _, c := range list(pod[field]) {
				env := effectiveEnv(c, ns)
				for _, f := range families {
					d, ok := f.resolve(env, c, pod)
					if !ok || ownService(d.hostname(), services) {
						continue
					}
					k := d.key()
					if cur, seen := byKey[k]; seen {
						if !slices.Contains(cur.By, by) {
							cur.By = append(cur.By, by)
						}
						continue
					}
					d.By = []string{by}
					byKey[k] = &d
					order = append(order, k)
				}
			}
		}
	}
	out := make([]Datastore, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out
}

// resolve reads the family's settings from env. ok is false when the
// container does not read this family (no host variable).
func (f family) resolve(env map[string]Value, c any, pod map[string]any) (Datastore, bool) {
	get := func(names []string) Value {
		for _, n := range names {
			if v, ok := env[n]; ok && v.Set() {
				return v
			}
		}
		return Value{}
	}
	d := Datastore{Kind: f.kind, Host: get(f.host)}
	if !d.Host.Set() {
		return d, false
	}
	d.Port, d.User, d.Password = get(f.port), get(f.user), get(f.password)
	d.Database, d.SSLMode, d.Login = get(f.database), get(f.sslMode), get(f.login)
	d.Insecure = get(f.insecure)
	if f.kind == "redis" {
		d.TLS = env[redisTLSVar(c)]
	} else {
		d.TLS = get(f.tls)
	}
	if path := get(f.caFile).Literal; path != "" {
		d.CA = mountedSecretKey(c, pod, path)
	}
	// The console reads POSTGRES_AUTH_MODE=iam where the others read
	// POSTGRES_LOGIN; only "password" or nothing means a password.
	if f.kind == "postgres" && !d.Login.Set() {
		if m := env["POSTGRES_AUTH_MODE"]; m.Set() && !strings.EqualFold(m.Literal, "password") {
			d.Login = m
		}
	}
	return d, true
}

// redisTLSVar is the variable a Redis client turns TLS on with: TrustGate
// reads REDIS_TLS_ENABLED, the others REDIS_TLS. A client that does not see
// its own variable connects in plaintext, whatever the other one says.
func redisTLSVar(c any) string {
	image, _ := dig(c, "image").(string)
	if i := strings.LastIndex(image, "@"); i >= 0 {
		image = image[:i]
	}
	name := image[strings.LastIndex(image, "/")+1:]
	if i := strings.Index(name, ":"); i >= 0 {
		name = name[:i]
	}
	if name == "agentgateway" {
		return "REDIS_TLS_ENABLED"
	}
	return "REDIS_TLS"
}

// hostname is the host the datastore's Host names, without a port or scheme.
func (d Datastore) hostname() string {
	h := d.Host.Literal
	switch d.Kind {
	case "clickhouse-http":
		if u, err := url.Parse(h); err == nil {
			return u.Hostname()
		}
	case "clickhouse":
		if host, _, err := net.SplitHostPort(h); err == nil {
			return host
		}
	}
	return h
}

// ownService reports whether host is one of the release's own Services, by
// its short name or its cluster DNS name.
func ownService(host string, services map[string]bool) bool {
	if host == "" {
		return false
	}
	name, rest, _ := strings.Cut(strings.ToLower(host), ".")
	if !services[name] {
		return false
	}
	return rest == "" || strings.Contains("."+rest+".", ".svc.")
}

// mountedSecretKey finds the Secret key a container sees at path, through the
// pod's Secret volumes.
func mountedSecretKey(c any, pod map[string]any, path string) Value {
	for _, m := range list(dig(c, "volumeMounts")) {
		mount, _ := dig(m, "mountPath").(string)
		vol, _ := dig(m, "name").(string)
		rel, ok := strings.CutPrefix(path, strings.TrimSuffix(mount, "/")+"/")
		if mount == "" || !ok {
			continue
		}
		for _, v := range list(pod["volumes"]) {
			if n, _ := dig(v, "name").(string); n != vol {
				continue
			}
			secret, _ := dig(v, "secret", "secretName").(string)
			if secret == "" {
				return Value{}
			}
			key := rel
			for _, it := range list(dig(v, "secret", "items")) {
				if p, _ := dig(it, "path").(string); p == rel {
					key, _ = dig(it, "key").(string)
				}
			}
			return Value{Secret: secret, Key: key}
		}
	}
	return Value{}
}

// envData holds the data of the ConfigMaps and Secrets the release renders.
type envData struct {
	configMaps map[string]map[string]string
	secrets    map[string]map[string]string
	keys       SecretKeys
}

func renderedData(objs []Object) envData {
	r := envData{configMaps: map[string]map[string]string{}, secrets: map[string]map[string]string{}}
	for _, o := range objs {
		switch o.Kind() {
		case "ConfigMap":
			m := map[string]string{}
			if d, ok := o["data"].(map[string]any); ok {
				for k, v := range d {
					if s, ok := v.(string); ok {
						m[k] = s
					}
				}
			}
			r.configMaps[o.Name()] = m
		case "Secret":
			m := map[string]string{}
			if d, ok := o["data"].(map[string]any); ok {
				for k, v := range d {
					if s, ok := v.(string); ok {
						if b, err := base64.StdEncoding.DecodeString(s); err == nil {
							m[k] = string(b)
						}
					}
				}
			}
			if d, ok := o["stringData"].(map[string]any); ok {
				for k, v := range d {
					if s, ok := v.(string); ok {
						m[k] = s
					}
				}
			}
			r.secrets[o.Name()] = m
		}
	}
	return r
}

// credentialKeys are the variables whose value is a credential: they are
// always read from their Secret, even one the release renders.
var credentialKeys = map[string]bool{"DB_PASSWORD": true, "POSTGRES_PASSWORD": true, "REDIS_PASSWORD": true, "CLICKHOUSE_PASSWORD": true}

// effectiveEnv is the environment a container sees, as Kubernetes builds it:
// envFrom in order, later sources winning, then env on top. The value of a
// Secret the release does not render is known only at run time, so a
// variable it sets becomes a read of that key.
func effectiveEnv(c any, r envData) map[string]Value {
	env := map[string]Value{}
	for _, e := range list(dig(c, "envFrom")) {
		prefix, _ := dig(e, "prefix").(string)
		if name, _ := dig(e, "configMapRef", "name").(string); name != "" {
			for k, v := range r.configMaps[name] {
				env[prefix+k] = Value{Literal: v}
			}
			continue
		}
		name, _ := dig(e, "secretRef", "name").(string)
		if name == "" {
			continue
		}
		if data, ok := r.secrets[name]; ok {
			for k, v := range data {
				env[prefix+k] = secretValue(prefix+k, name, k, v)
			}
			continue
		}
		// A Secret the release does not render sets the families' variables
		// it holds in the cluster: each becomes a read of that key, falling
		// back to what earlier sources set.
		if prefix == "" && r.keys != nil {
			vars := FamilyVars()
			for _, k := range r.keys(name) {
				if slices.Contains(vars, k) {
					env[k] = Value{Literal: env[k].Literal, Secret: name, Key: k}
				}
			}
		}
	}
	for _, e := range list(dig(c, "env")) {
		name, _ := dig(e, "name").(string)
		if name == "" {
			continue
		}
		if v, ok := dig(e, "value").(string); ok {
			env[name] = Value{Literal: v}
			continue
		}
		if cm, _ := dig(e, "valueFrom", "configMapKeyRef", "name").(string); cm != "" {
			key, _ := dig(e, "valueFrom", "configMapKeyRef", "key").(string)
			if v, ok := r.configMaps[cm][key]; ok {
				env[name] = Value{Literal: v}
			} else {
				delete(env, name)
			}
			continue
		}
		if s, _ := dig(e, "valueFrom", "secretKeyRef", "name").(string); s != "" {
			key, _ := dig(e, "valueFrom", "secretKeyRef", "key").(string)
			if data, ok := r.secrets[s]; ok {
				if v, ok := data[key]; ok {
					env[name] = secretValue(name, s, key, v)
				} else {
					delete(env, name)
				}
				continue
			}
			env[name] = Value{Secret: s, Key: key}
			continue
		}
		delete(env, name) // fieldRef, resourceFieldRef: not a datastore setting
	}
	return env
}

// secretValue is a key of a Secret the release renders: its value when it is
// not a credential, else a read of that key.
func secretValue(name, secret, key, v string) Value {
	if credentialKeys[name] {
		return Value{Secret: secret, Key: key}
	}
	return Value{Literal: v}
}

// FamilyVars are every variable the datastore families read. The chart's
// preflight hook keeps the same list.
func FamilyVars() []string {
	var out []string
	for _, f := range families {
		for _, names := range [][]string{f.host, f.port, f.user, f.password, f.database, f.sslMode, f.login, f.tls, f.insecure, f.caFile} {
			out = append(out, names...)
		}
	}
	return out
}
