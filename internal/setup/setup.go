// Package setup turns install choices (where images come from, which database
// and Redis to use) into chart values and the Secrets that carry their
// credentials. Credentials never go into values.
package setup

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/NeuralTrust/ntctl/internal/secrets"
	"github.com/NeuralTrust/ntctl/internal/values"
)

// Secret names and keys for a PostgreSQL and Redis the chart does not run.
// They are the names the chart's examples and docs use, so an install made by
// ntctl and one made with helm look the same. Installs made by earlier ntctl
// versions keep their ntctl-postgresql / ntctl-redis Secrets: upgrades reuse
// the release's values and never rename them.
//
// #nosec G101 -- these are Secret and key names, not credentials
const (
	PostgresSecret = "external-postgresql" // #nosec G101 -- a Secret name, not a credential
	PostgresKey    = "POSTGRES_PASSWORD"
	RedisSecret    = "external-redis"
	// RedisURLKey holds the whole URL, password included, for data-plane-api.
	RedisURLKey = "REDIS_URL"

	// AdminSecret holds the console's first admin in external and saas
	// installs, under the keys the chart reads by default.
	AdminSecret   = "onprem-superadmin"
	AdminEmailKey = "ONPREM_SUPERADMIN_EMAIL"
	AdminPassKey  = "ONPREM_SUPERADMIN_PASSWORD" // #nosec G101 -- a key name, not a credential

	// EmailSecret holds the credential of the email provider the console
	// sends with, under the keys the chart reads by default
	// (global.email.existingSecret).
	EmailSecret = "email-credentials"
)

// The keys of EmailSecret, one set per provider.
//
// #nosec G101 -- key names, not credentials
const (
	ResendKey       = "RESEND_API_KEY"
	SMTPPasswordKey = "SMTP_PASSWORD"
	SESKeyIDKey     = "SES_ACCESS_KEY_ID"
	SESSecretKey    = "SES_SECRET_ACCESS_KEY"
)

// OwnSecrets are the names of every Secret ntctl may create in an install
// namespace, including the ones earlier versions used.
func OwnSecrets() []string {
	return []string{secrets.PullSecret, PostgresSecret, RedisSecret, "ntctl-postgresql", "ntctl-redis", AdminSecret, EmailSecret,
		"agentgateway-config-sync", "trustguard-config-sync", "dataagent-enrolment-trustgate", "dataagent-enrolment-trustguard"}
}

// Images says where the cluster pulls images from. An empty Registry means
// the NeuralTrust registry, authenticated with RegistryKey.
type Images struct {
	Registry    string
	RegistryKey []byte
	// KeyFile is the file RegistryKey was read from.
	KeyFile  string
	Username string
	Password string
	// NodeIdentity means the nodes pull with their own cloud identity (ECR,
	// Artifact Registry, ACR) and no pull Secret is used.
	NodeIdentity bool
}

// Postgres is an external PostgreSQL.
type Postgres struct {
	Host     string
	Port     int
	User     string
	Password string
	Database string
	SSLMode  string
}

// Redis is an external Redis.
type Redis struct {
	Host     string
	Port     int
	Username string
	Password string
	TLS      bool
}

// URL is the Redis as one URL, database 0, the form data-plane-api reads:
// rediss:// for TLS, the user and password escaped.
func (r Redis) URL() string {
	u := url.URL{Scheme: "redis", Host: net.JoinHostPort(r.Host, strconv.Itoa(r.Port)), Path: "/0"}
	if r.TLS {
		u.Scheme = "rediss"
	}
	switch {
	case r.Username != "":
		u.User = url.UserPassword(r.Username, r.Password)
	case r.Password != "":
		u.User = url.UserPassword("", r.Password)
	}
	return u.String()
}

// Admin is the console's first admin in an external or saas install.
type Admin struct {
	Email    string
	Password string
	// Existing means the Secret is already in place and kept as it is.
	Existing bool
}

// Email is how the console sends mail (invitations, alerts) in an external
// or saas install. The provider, addresses and server go in the values; the
// credential alone goes in EmailSecret, and only the chosen provider's.
type Email struct {
	// Provider is resend, smtp or ses.
	Provider string
	From     string
	ReplyTo  string
	// APIKey is Resend's.
	APIKey string
	// SMTP server and login; an empty Password is an unauthenticated relay.
	SMTPHost   string
	SMTPPort   int
	SMTPSecure bool
	SMTPUser   string
	Password   string
	// SES region and keys; empty keys use the pod's IAM role.
	SESRegion       string
	AccessKeyID     string
	SecretAccessKey string
}

// credential returns the keys of EmailSecret, or nil when the provider
// needs no Secret.
func (e *Email) credential() map[string]string {
	switch {
	case e.Provider == "resend" && e.APIKey != "":
		return map[string]string{ResendKey: e.APIKey}
	case e.Provider == "smtp" && e.Password != "":
		return map[string]string{SMTPPasswordKey: e.Password}
	case e.Provider == "ses" && e.AccessKeyID != "":
		return map[string]string{SESKeyIDKey: e.AccessKeyID, SESSecretKey: e.SecretAccessKey}
	}
	return nil
}

// Answers are the install choices. Nil datastores stay in the cluster; a nil
// Admin leaves the bootstrap admin to the values, and a nil Email leaves the
// console without email, which can be set up later.
type Answers struct {
	Images   Images
	Postgres *Postgres
	Redis    *Redis
	Admin    *Admin
	Email    *Email
}

// Values returns the chart values the answers stand for.
func (a Answers) Values() map[string]any {
	global := map[string]any{}
	if a.Images.Registry != "" {
		global["imageRegistry"] = a.Images.Registry
		global["imageRegistryScope"] = "all"
		if a.Images.NodeIdentity {
			global["imagePullSecrets"] = []any{"none"}
		}
	}
	if pg := a.Postgres; pg != nil {
		global["postgresql"] = map[string]any{
			"deploy":         false,
			"host":           pg.Host,
			"port":           pg.Port,
			"user":           pg.User,
			"database":       pg.Database,
			"sslMode":        pg.SSLMode,
			"passwordSecret": map[string]any{"name": PostgresSecret, "key": PostgresKey},
		}
	}
	// data-plane-api reads one REDIS_URL. Composed by the chart from the
	// values, it would name the default host and no password, since both
	// live in the Secret; so it takes the URL from the Secret too.
	var dataPlaneAPI map[string]any
	if a.Redis != nil {
		redis := map[string]any{
			"deploy":         false,
			"existingSecret": map[string]any{"name": RedisSecret},
		}
		// The Secret's REDIS_TLS reaches TrustGuard, but TrustGate reads
		// REDIS_TLS_ENABLED, which the chart maps from the Secret only when
		// global.redis.tls is set: without it TrustGate connects in
		// plaintext to a TLS-only Redis.
		if a.Redis.TLS {
			redis["tls"] = "true"
		}
		global["redis"] = redis
		dataPlaneAPI = map[string]any{"dataPlane": map[string]any{"components": map[string]any{"api": map[string]any{
			"redis": map[string]any{"existingSecret": map[string]any{"name": RedisSecret, "key": RedisURLKey}},
		}}}}
	}
	if a.Admin != nil {
		global["superadmin"] = map[string]any{"existingSecret": map[string]any{"name": AdminSecret}}
	}
	if e := a.Email; e != nil {
		email := map[string]any{"provider": e.Provider, "from": e.From}
		if e.ReplyTo != "" {
			email["replyTo"] = e.ReplyTo
		}
		switch e.Provider {
		case "smtp":
			smtp := map[string]any{"host": e.SMTPHost, "port": e.SMTPPort, "secure": e.SMTPSecure}
			if e.SMTPUser != "" {
				smtp["user"] = e.SMTPUser
			}
			email["smtp"] = smtp
		case "ses":
			email["ses"] = map[string]any{"region": e.SESRegion}
		}
		if e.credential() != nil {
			email["existingSecret"] = map[string]any{"name": EmailSecret}
		}
		global["email"] = email
	}
	out := map[string]any{}
	if len(global) > 0 {
		out["global"] = global
	}
	if dataPlaneAPI != nil {
		out["data-plane-api"] = dataPlaneAPI
	}
	return out
}

// Secrets returns the Secrets the answers need. A pull Secret is included
// only when credentials were given.
func (a Answers) Secrets(ns string) ([]*corev1.Secret, error) {
	var out []*corev1.Secret
	switch {
	case a.Images.Registry == "" && len(a.Images.RegistryKey) > 0:
		s, err := secrets.Pull(ns, a.Images.RegistryKey)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	case a.Images.Registry != "" && a.Images.Username != "":
		s, err := secrets.DockerRegistry(ns, secrets.PullSecret, RegistryServer(a.Images.Registry), a.Images.Username, a.Images.Password)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if pg := a.Postgres; pg != nil {
		out = append(out, secrets.Opaque(ns, PostgresSecret, map[string]string{PostgresKey: pg.Password}))
	}
	// The hybrid workloads load this Secret whole (envFrom) and take the
	// endpoint from it as well as the password, so it holds both.
	if r := a.Redis; r != nil {
		out = append(out, secrets.Opaque(ns, RedisSecret, map[string]string{
			"REDIS_HOST":     r.Host,
			"REDIS_PORT":     strconv.Itoa(r.Port),
			"REDIS_USERNAME": r.Username,
			"REDIS_PASSWORD": r.Password,
			"REDIS_TLS":      strconv.FormatBool(r.TLS),
			RedisURLKey:      r.URL(),
		}))
	}
	if ad := a.Admin; ad != nil && !ad.Existing {
		out = append(out, secrets.Opaque(ns, AdminSecret, map[string]string{AdminEmailKey: ad.Email, AdminPassKey: ad.Password}))
	}
	if e := a.Email; e != nil {
		if c := e.credential(); c != nil {
			out = append(out, secrets.Opaque(ns, EmailSecret, c))
		}
	}
	return out, nil
}

// Summary describes the answers without any credential. vals are the
// effective values, which describe a datastore the answers leave alone.
func (a Answers) Summary(vals map[string]any) []string {
	var out []string
	switch {
	case a.Images.Registry == "":
		out = append(out, "Images:     NeuralTrust registry")
	case a.Images.NodeIdentity:
		out = append(out, "Images:     "+a.Images.Registry+" (nodes authenticate with their own identity)")
	case a.Images.Username != "":
		out = append(out, "Images:     "+a.Images.Registry+" (user "+a.Images.Username+")")
	default:
		out = append(out, "Images:     "+a.Images.Registry+" (existing pull Secret)")
	}
	if pg := a.Postgres; pg != nil {
		out = append(out, fmt.Sprintf("PostgreSQL: %s@%s:%d/%s (sslmode=%s)", pg.User, pg.Host, pg.Port, pg.Database, pg.SSLMode))
	} else {
		out = append(out, "PostgreSQL: "+fromValues(vals, "postgresql"))
	}
	if r := a.Redis; r != nil {
		tls := ""
		if r.TLS {
			tls = " (TLS)"
		}
		out = append(out, fmt.Sprintf("Redis:      %s:%d%s", r.Host, r.Port, tls))
	} else {
		out = append(out, "Redis:      "+fromValues(vals, "redis"))
	}
	switch ad := a.Admin; {
	case ad == nil:
	case ad.Existing:
		out = append(out, "Admin:      from the existing Secret "+AdminSecret)
	default:
		out = append(out, "Admin:      "+ad.Email+" (first sign-in to the console)")
	}
	switch e := a.Email; {
	case e == nil:
	case e.Provider == "resend":
		out = append(out, "Email:      Resend, from "+e.From)
	case e.Provider == "smtp":
		out = append(out, fmt.Sprintf("Email:      SMTP %s:%d, from %s", e.SMTPHost, e.SMTPPort, e.From))
	case e.AccessKeyID == "":
		out = append(out, "Email:      Amazon SES "+e.SESRegion+" (the pods' IAM role), from "+e.From)
	default:
		out = append(out, "Email:      Amazon SES "+e.SESRegion+", from "+e.From)
	}
	return out
}

var sslModes = map[string]bool{"disable": true, "allow": true, "prefer": true, "require": true, "verify-ca": true, "verify-full": true}

// ParsePostgres reads postgres://user:password@host:port/database?sslmode=...
// The port defaults to 5432, the database to "neuraltrust" and sslmode to
// require, since an external database is reached over the network.
func ParsePostgres(raw string) (*Postgres, error) {
	return parsePostgres(raw, true)
}

// ParsePostgresAddress is ParsePostgres with the password optional, for
// --secrets-mode print, where the operator puts it in the Secret themselves.
func ParsePostgresAddress(raw string) (*Postgres, error) {
	return parsePostgres(raw, false)
}

func parsePostgres(raw string, needPassword bool) (*Postgres, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("expected postgres://user:password@host:5432/database?sslmode=require")
	}
	pg := &Postgres{Host: u.Hostname(), Port: 5432, Database: strings.TrimPrefix(u.Path, "/"), SSLMode: "require"}
	if pg.Host == "" {
		return nil, errors.New("the connection string has no host")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("the connection string has no user")
	}
	pg.User = u.User.Username()
	pg.Password, _ = u.User.Password()
	if pg.Password == "" && needPassword {
		return nil, errors.New("the connection string has no password; IAM authentication is configured with -f values instead")
	}
	if p := u.Port(); p != "" {
		if pg.Port, err = strconv.Atoi(p); err != nil {
			return nil, fmt.Errorf("invalid port %q", p)
		}
	}
	if pg.Database == "" {
		pg.Database = "neuraltrust"
	}
	if m := u.Query().Get("sslmode"); m != "" {
		if !sslModes[m] {
			return nil, fmt.Errorf("unknown sslmode %q", m)
		}
		pg.SSLMode = m
	}
	return pg, nil
}

// ParseRedis reads redis://[user:password@]host:port, or rediss:// for TLS.
func ParseRedis(raw string) (*Redis, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") {
		return nil, errors.New("expected redis://:password@host:6379, or rediss:// for TLS")
	}
	r := &Redis{Host: u.Hostname(), Port: 6379, TLS: u.Scheme == "rediss"}
	if r.Host == "" {
		return nil, errors.New("the Redis URL has no host")
	}
	if u.User != nil {
		r.Username = u.User.Username()
		r.Password, _ = u.User.Password()
	}
	if p := u.Port(); p != "" {
		if r.Port, err = strconv.Atoi(p); err != nil {
			return nil, fmt.Errorf("invalid port %q", p)
		}
	}
	return r, nil
}

// RegistryServer is the host part of a registry address, which is what pull
// credentials are keyed by: registry.example.com/team/neuraltrust becomes
// registry.example.com.
func RegistryServer(addr string) string {
	addr = strings.TrimPrefix(strings.TrimPrefix(addr, "https://"), "http://")
	host, _, _ := strings.Cut(addr, "/")
	return host
}

// fromValues describes global.<name> (postgresql or redis): in the cluster,
// unless the values point it at one of their own.
func fromValues(vals map[string]any, name string) string {
	host, _ := values.Get(vals, "global", name, "host").(string)
	if host == "" && fmt.Sprint(values.Get(vals, "global", name, "deploy")) != "false" {
		return "in the cluster"
	}
	if host == "" {
		host = "your own"
	}
	var how []string
	if strings.EqualFold(fmt.Sprint(values.Get(vals, "global", name, "authMode")), "iam") {
		how = append(how, "IAM")
	}
	if values.Get(vals, "global", name, "cluster") == true {
		how = append(how, "cluster")
	}
	if len(how) > 0 {
		host += " (" + strings.Join(how, ", ") + ")"
	}
	return host + ", from your values"
}
