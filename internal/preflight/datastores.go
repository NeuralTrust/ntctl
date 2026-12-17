package preflight

import (
	"fmt"
	"slices"
	"strings"

	"github.com/NeuralTrust/ntctl/internal/probe"
)

// DatastoresCode is the in-cluster datastore check's code.
const DatastoresCode = "NT-PF-014"

// datastoreFix says what to do for each step a datastore failed at.
var datastoreFix = map[string]string{
	probe.StepConfig:   "Set the datastore's host and port: global.postgresql.host / global.redis.host, a service's own database or redis block, or the Secret that holds them.",
	probe.StepDNS:      "The cluster's DNS does not resolve the datastore's host. Use the address your cloud gives the instance (its private endpoint, as seen from the cluster), or pin it with global.hostAliases.",
	probe.StepTCP:      "Pods cannot open a connection to the datastore. Allow the cluster's nodes or pods on its port: the instance's authorized networks or firewall, a security group, a private endpoint or peering, a NetworkPolicy.",
	probe.StepTLS:      "The TLS settings do not match the server. PostgreSQL: global.postgresql.sslMode (require needs a server with TLS; verify-full needs a certificate valid for the host, from a CA the system trusts). Redis: global.redis.tls \"true\" when the server takes TLS only (each service reads it under its own name, so set it in the values rather than only in the Secret), and global.redis.caSecret when no public CA signs its certificate.",
	probe.StepAuth:     "The datastore refuses the login. Check the user in the values and the password in the Secret named on the line (`ntctl install` writes external-postgresql / external-redis), and that the server allows this user from the cluster's addresses (pg_hba.conf, the Redis ACL).",
	probe.StepDatabase: "The login works but the database does not exist or the user may not connect to it. Create it and GRANT CONNECT to the user, or let the chart create it (global.postgresql.managedBootstrap).",
	probe.StepServer:   "The datastore refused for another reason; its message is on the line.",
}

var datastoreOrder = []string{probe.StepConfig, probe.StepDNS, probe.StepTCP, probe.StepTLS, probe.StepAuth, probe.StepDatabase, probe.StepServer}

// Datastores turns the datastore half of the probe's report into a check
// result: OK when every datastore answered (a login that could not be tried
// is said, not failed), else a failure with the fix for each step.
func Datastores(rs []probe.Result, skipped []string, err error) Result {
	r := Result{Code: DatastoresCode, Check: "datastore"}
	if err != nil {
		r.Severity = Warn
		r.Message = "the release's PostgreSQL and Redis were not checked from inside the cluster: " + err.Error()
		r.Fix = egressNotRun(err)
		return r
	}
	var ok, notes []string
	failed := map[string]bool{}
	for _, p := range merged(rs) {
		name := datastoreName(p)
		if p.OK() {
			ok = append(ok, name)
			if p.Note != "" {
				notes = append(notes, name+": "+p.Note)
			}
			continue
		}
		failed[p.Step] = true
		line := fmt.Sprintf("%s: %s: %s", name, p.Step, p.Error)
		if p.Step == probe.StepAuth && p.Credential != "" {
			line += " (password from " + p.Credential + ")"
		}
		if len(p.By) > 0 {
			line += " [used by " + strings.Join(p.By, ", ") + "]"
		}
		r.Detail = append(r.Detail, line)
	}
	for _, s := range skipped {
		notes = append(notes, "not checked: "+s)
	}
	if len(failed) == 0 {
		r.Severity = OK
		r.Message = "pods reach and log in to the release's datastores: " + strings.Join(ok, ", ")
		if len(ok) == 0 {
			r.Message = "none of the release's datastores could be checked yet"
		}
		r.Detail = notes
		return r
	}
	r.Severity = Fail
	r.Message = fmt.Sprintf("pods cannot use %d of the %s the release connects to", len(r.Detail), plural(len(r.Detail)+len(ok), "datastore"))
	r.Detail = append(r.Detail, notes...)
	var fixes []string
	for _, s := range datastoreOrder {
		if failed[s] {
			fixes = append(fixes, datastoreFix[s])
		}
	}
	r.Fix = strings.Join(fixes, " ")
	return r
}

// datastoreName describes a checked datastore without credentials.
func datastoreName(p probe.Result) string {
	name := map[string]string{probe.Postgres: "PostgreSQL", probe.Redis: "Redis"}[p.Kind] + " "
	if p.User != "" && p.Kind == probe.Postgres {
		name += p.User + "@"
	}
	name += p.Addr
	if p.Database != "" {
		name += "/" + p.Database
	}
	return name
}

// merged folds results that are the same datastore with the same outcome:
// workloads that read their settings under different names, which only the
// pod could tell apart, are one line.
func merged(rs []probe.Result) []probe.Result {
	var out []probe.Result
	at := map[string]int{}
	for _, p := range rs {
		k := strings.Join([]string{p.Kind, p.Addr, p.User, p.Database, p.Step, p.Error, p.Note, p.Credential}, "\x00")
		i, seen := at[k]
		if !seen {
			at[k] = len(out)
			p.By = append([]string(nil), p.By...)
			out = append(out, p)
			continue
		}
		for _, b := range p.By {
			if !slices.Contains(out[i].By, b) {
				out[i].By = append(out[i].By, b)
			}
		}
	}
	return out
}
