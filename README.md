# ntctl

`ntctl` installs and operates the NeuralTrust platform on Kubernetes. It is a
single binary with Helm built in, so you need neither `helm` nor `kubectl`.

It installs the same [`neuraltrust-platform`](https://github.com/NeuralTrust/neuraltrust-platform)
chart you would install with Helm, from the same values. You can switch between
`ntctl` and plain `helm` at any time.

## Install

```sh
curl -sSfL https://raw.githubusercontent.com/NeuralTrust/ntctl/main/install.sh | sh
```

The script downloads the release for your OS and architecture and checks it
against `checksums.txt`. If [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
is installed, it also verifies that `checksums.txt` was signed by this
repository's release workflow. Set `NTCTL_REQUIRE_SIGNATURE=1` to make that
mandatory, `NTCTL_VERSION=v0.1.0` to install one release instead of the latest,
and `NTCTL_INSTALL_DIR` to choose the directory (by default `/usr/local/bin`
if it is writable, otherwise `~/.local/bin`).

Prefer to inspect first? Download the script, read it, then run it with `sh`.
On Windows, download `ntctl_windows_amd64.zip` from
[Releases](https://github.com/NeuralTrust/ntctl/releases). With Go installed:

```sh
go install github.com/NeuralTrust/ntctl/cmd/ntctl@latest
```

## Quick start

You need:

- a Kubernetes cluster your kubeconfig points at;
- the tokens for your products: sign in with `ntctl login`, or copy them from
  the NeuralTrust console;
- either the registry key file NeuralTrust sent you, or your own registry with
  the images mirrored into it.

```sh
ntctl install
```

On a terminal, `ntctl install` asks for what it needs. Each question has a
default, so pressing Enter takes a working choice:

| Question | Default | Alternative |
|---|---|---|
| Where the control plane runs | NeuralTrust hosts it (hybrid) | in this cluster (external), or in this cluster serving data planes elsewhere (saas); see [Deployment modes](#deployment-modes) |
| Base domain for the endpoints | (required) | |
| Platform | detected from the cluster | aws, gcp, azure, openshift, kubernetes |
| How the endpoints are exposed (asked only when the cluster has a Gateway API Gateway) | Ingresses; a Gateway when the cluster has no IngressClass and is not GKE | HTTPRoutes on one of the cluster's Gateways |
| Products (hybrid) | `trustgate`, `trustguard` | any of `trustgate`, `trustguard`, `dataPlane` |
| data-plane-api (external and saas) | No | Yes: deploys data-plane-api, the TrustTest red-teaming and evaluation API. See [data-plane-api](#data-plane-api) |
| [Support telemetry](#support-telemetry) (external and saas; hybrid installs answer it with operational telemetry) | No | Yes: the watchdog sends TrustGate and TrustGuard health metrics to NeuralTrust support, in the region you choose, with the enrolment token NeuralTrust issues |
| [Operational telemetry](#operational-telemetry) | No | Yes: TrustGate and TrustGuard send a fixed list of health metrics, and no traces, to NeuralTrust in hybrid installs, or traces and metrics to your in-cluster collector otherwise |
| Where images come from | the NeuralTrust registry, with your key file | your own registry: its address, and either a username and password or the nodes' own identity (ECR, Artifact Registry, ACR) |
| PostgreSQL | run it in the cluster | your own, as a connection string `postgres://user:password@host:5432/database?sslmode=require` |
| Redis | run it in the cluster | your own, as `redis://:password@host:6379`, or `rediss://` for TLS |
| Console tokens | from the console, when signed in | asked for each product you install (hybrid only) |
| The console's first admin (external and saas only) | (required) | an existing `onprem-superadmin` Secret, or your own named in `global.superadmin.existingSecret.name` |

Passwords, tokens and connection strings are typed with input hidden. They are
stored only in Kubernetes Secrets in the install namespace: never in a file, a
log, or the Helm release. Your own PostgreSQL must already have the user and
database; NeuralTrust creates its tables on first start.

Then `ntctl install`:

1. Checks the cluster against what this install needs: storage, ingress (or,
   with HTTPRoutes, that the Gateway exists and admits the namespace),
   capacity, and every Secret it reads. When the values name a Secret for the
   console's email credential (`global.email.existingSecret.name`) and it, or
   its key, is missing, it warns and prints the command that creates it: the
   platform runs without email, but the console sends no sign-in links or
   invitations.

   Capacity counts only the nodes each workload can run on: a GPU pool or a
   tainted system pool does not count for general workloads, and GPU workers
   need a node that matches their selector. It also subtracts what pods already
   running there request. Above 85% of the free capacity it warns, because a
   rolling upgrade needs room for an extra pod; above 100% it stops. A cluster
   with Cluster Autoscaler or Karpenter only gets a warning, since it adds
   nodes when pods are pending. When Cluster Autoscaler reports every node pool
   at its maximum size, the warning says so, because no node will come.

   Room in total is not enough: each pod needs one node with room for its CPU
   and memory together. ntctl places every replica on the nodes, largest first,
   and warns when one is left without a node.

   An upgrade also counts the extra pods its rolling updates start before the
   old ones stop. When the release fits once upgraded but not while it rolls,
   it warns: add a node, or scale the application Deployments to 0 so the data
   stores restart first.

   GPU workers also need GPU slots: the nodes they can run on must advertise
   `nvidia.com/gpu` (the NVIDIA device plugin runs there) and have a free slot
   for every worker pod. With CUDA MPS or time-slicing, a node advertises one
   slot per client, so slots are GPUs × clients per GPU. Too few slots stops
   the install, or warns with an autoscaler or `--ignore-capacity`; a GPU pool
   that advertises no `nvidia.com/gpu` at all always stops it.
2. Shows the cluster and the choices it is about to apply, and asks for
   confirmation.
3. Creates the Secrets, installs the chart, waits until every workload is
   ready, and prints the DNS records to create. On OpenShift, hosts under the
   cluster's ingress domain are listed as covered by its wildcard DNS instead,
   and the Routes are shown with whether the router admitted them. While it
   waits it says what is ready and what it still waits for. Pods that admission
   refuses (an OpenShift SecurityContextConstraint, or the namespace's Pod
   Security level) are reported as soon as they are seen, with the fix. A
   failure that waiting does not fix (an image that cannot be pulled, a missing
   Secret, a crash loop, pods admission refuses, a config-sync token another
   control plane issued) stops the wait once it has lasted four minutes,
   instead of running to the timeout; `--stop-early=false` waits the full
   `--timeout`. When an install or upgrade does not become ready, what
   `ntctl doctor` finds wrong is printed with it.
4. Writes the values it used to `neuraltrust-values.yaml`. The file holds no
   credentials. Pass it to `helm` or your GitOps tool if you move away from
   `ntctl`.

### Adding a product later

Run `ntctl install` again. When the namespace already has the install, it
finds that before asking anything and adds products to it instead:

```sh
ntctl install                          # asks which products to add
ntctl install --products trustguard --yes
```

- It asks only which products to add, offering the ones not installed, and
  then their console tokens. Domain, platform, exposure, images, PostgreSQL,
  Redis, operational telemetry and support telemetry stay as the install has
  them.
- It stays on the installed chart version unless you pass `--version`.
- It checks the cluster as an upgrade does, so capacity counts only what is
  added. It then shows every resource that changes and asks before applying.
  If the change does not become ready, the last working revision is restored.
- When every product you chose is already installed, it says so and changes
  nothing, so running the same command twice is safe. Without a terminal it
  adds only what `--products` names.
- `--domain`, `--platform`, `--gateway`, `--image-registry` or `--mode` with a
  value that differs from the install, or `-f` values that do, are refused
  rather than applied. Change those with `ntctl upgrade`. A registry key is not
  needed, since the install keeps its pull settings.
- An install that failed, or was interrupted, gets nothing added: it says how
  to recover first (`ntctl doctor`, then `ntctl upgrade`).
- When `neuraltrust-values.yaml` (or `--save-values`) is still there, it is
  updated to match.

`ntctl upgrade --products` does the same without questions. See
[Adding or removing a product](#adding-or-removing-a-product).

### Without questions

Anything you set on the command line, in a `-f` values file, or in the
environment is not asked. `--yes` takes the defaults for the rest and skips the
confirmation, for CI. Operational and support telemetry then stay off unless
you pass `--operational-telemetry=true` or `--support-telemetry=true`:

```sh
export NT_TRUSTGATE_CONFIG_SYNC_TOKEN=...   NT_TRUSTGATE_ENROLMENT_TOKEN=...
export NT_TRUSTGUARD_CONFIG_SYNC_TOKEN=...  NT_TRUSTGUARD_ENROLMENT_TOKEN=...
export NT_POSTGRES_URL='postgres://user:password@db.example.com:5432/neuraltrust?sslmode=require'
export NT_REDIS_URL='rediss://:password@cache.example.com:6380'
export NT_REGISTRY_USERNAME=robot NT_REGISTRY_PASSWORD=...
# external and saas installs only:
export ONPREM_SUPERADMIN_EMAIL=admin@example.com ONPREM_SUPERADMIN_PASSWORD=...
export NT_EMAIL_PROVIDER=resend NT_EMAIL_FROM=alerts@example.com NT_RESEND_API_KEY=...

ntctl install --yes --domain platform.example.com \
  --image-registry registry.example.com/neuraltrust
```

| Setting | Flag | Environment |
|---|---|---|
| NeuralTrust registry key file | `--registry-key` | `NT_REGISTRY_KEY_FILE` |
| Your own registry | `--image-registry`, plus `--image-registry-node-auth` when nodes authenticate themselves | `NT_REGISTRY_USERNAME`, `NT_REGISTRY_PASSWORD` |
| Your own PostgreSQL | | `NT_POSTGRES_URL` |
| Your own Redis | | `NT_REDIS_URL` |
| Where the control plane runs | `--mode` | |
| Where TrustGuard's firewall runs (chart 4.x): `in-cluster` or `hosted` | `--firewall` | `NT_FIREWALL_JWT` for the hosted one |
| Whether data-plane-api (TrustTest red teaming) runs, in any mode | `--data-plane-api` | |
| [Support telemetry](#support-telemetry), and its region in external and saas | `--support-telemetry`, `--support-telemetry-region` | `NT_SUPPORT_TELEMETRY_TOKEN` (external and saas) |
| The console's first admin (external and saas) | | `ONPREM_SUPERADMIN_EMAIL`, `ONPREM_SUPERADMIN_PASSWORD` |
| How the console sends email (external and saas): `none` (the default), `resend`, `smtp` or `ses` | | `NT_EMAIL_PROVIDER`, `NT_EMAIL_FROM`, `NT_EMAIL_REPLY_TO`; `NT_RESEND_API_KEY`; `NT_SMTP_HOST`, `NT_SMTP_PORT` (587), `NT_SMTP_SECURE` (true), `NT_SMTP_USER`, `NT_SMTP_PASSWORD`; `NT_SES_REGION`, `NT_SES_ACCESS_KEY_ID`, `NT_SES_SECRET_ACCESS_KEY` (unset: the pods' IAM role) |

Connection strings and passwords are environment-only, so they stay out of
shell history.

From chart 4.0.0, TrustGuard uses the NeuralTrust-hosted firewall unless the
values say otherwise, and the hosted firewall needs this install's
`FIREWALL_JWT`. When TrustGuard is installed and the values leave the firewall
open, install asks whether to run it in this cluster (the default) or use the
hosted one. Hosted takes the JWT from `NT_FIREWALL_JWT`, from a
`trustguard-firewall` Secret already in the namespace (key `FIREWALL_JWT`), or
asks for it with input hidden, and stores a new one in that Secret. Either
`NT_FIREWALL_JWT` or the existing Secret picks the hosted firewall without
asking. Every JWT is checked before anything changes: a truncated or wrong
paste is refused with the reason, and the token is never printed. With `--yes`
and neither, the firewall runs in the cluster and install prints a warning;
pass `--firewall in-cluster` to choose that explicitly. `ntctl preflight`
settles the firewall the same way and takes the same `--firewall`. Charts
before 4.0.0 always run it in the cluster.

The PostgreSQL and Redis questions apply to hybrid installs, which share one
database user and one Redis. In external mode every service has its own
database user: configure that with `-f`, following
`values-managed-datastores.yaml.example` in the chart repository.

ntctl names the Secrets it creates the way the chart's examples do:
`external-postgresql` (key `POSTGRES_PASSWORD`), `external-redis`
(`REDIS_HOST`, `REDIS_PORT`, `REDIS_USERNAME`, `REDIS_PASSWORD`, `REDIS_TLS`:
the hybrid workloads load it whole, endpoint included; and `REDIS_URL`, which
data-plane-api reads) and, for the email
provider you choose, `email-credentials` (`RESEND_API_KEY`, `SMTP_PASSWORD`, or
`SES_ACCESS_KEY_ID` and `SES_SECRET_ACCESS_KEY`). Installs made by earlier
versions keep their `ntctl-postgresql` and `ntctl-redis` Secrets, since an
upgrade reuses the values and renames nothing.

### When only you may create Secrets

`ntctl install --dry-run` asks and checks the cluster as usual, lists every
Secret and resource the install would create, and stops. Nothing changes in
the cluster or the console, no file is written, and no password or token is
asked for. It creates no pod, so it names the addresses and datastores only the
install itself checks. Remove `--dry-run` from the same command to install.

With `--secrets-mode print`, `install` asks and checks the cluster as usual,
then changes nothing. It saves the values and prints the `kubectl` commands
that create the Secrets, with a `<…>` placeholder for every password, token and
key. Hosts, ports and user names are printed as they are. Neither the console
nor you are asked for a token, and the PostgreSQL connection string may leave
out the password:

```sh
ntctl install --secrets-mode print --domain platform.example.com
# run the printed kubectl commands, filling in each placeholder, then:
ntctl install -f neuraltrust-values.yaml
```

The second run finds the Secrets in place, keeps them, and installs.

### Generated credentials

The chart generates every credential the platform makes for itself, database
passwords, signing keys and certificates among them, in a Job it runs before
each install and upgrade, the secrets generator. It writes them once into
`platform-secrets` and its TLS Secrets, outside the release, so no later
render or GitOps sync changes them. Helm, ntctl, Argo CD and Flux run it with
nothing to configure.

Two cases need the Secrets made beforehand:

```sh
# A GitOps tool that skips Helm hooks: create them before the first sync.
ntctl secrets create -f neuraltrust-values.yaml
# Credentials kept in a vault: print them, with their values, to store there.
ntctl secrets print -f neuraltrust-values.yaml --output json > generated.json
```

Both render the chart with your values, so the keys follow the products and
install shape you run, and both read the namespace first: values in use are
kept, values earlier chart versions rendered are adopted, and only what is
missing is generated. `create` never changes a value that is already there.
A Secret the External Secrets Operator creates is only checked by the
generator, never written: it stops, naming the keys missing.
`print --offline` generates everything without reading the cluster.

### Signed in to the console

`ntctl login` signs you in to the NeuralTrust console in the browser, where you
also choose the organization. After that `ntctl install` gets the TrustGate and
TrustGuard tokens itself, so the console UI is not needed:

```sh
ntctl login                 # --region us for app.us.neuraltrust.ai
ntctl install
```

For each product, `install` offers the organization's existing private
instances or creates a new one, after you confirm the install. It then records
the instance's endpoint in the console. To choose without questions, name the
instance:

```sh
ntctl install --yes --domain platform.example.com --trustgate-instance edge-1
```

For each instance, an instance already named like the one install would
create (the domain, by default) is used instead of creating a second one, so
running an install again after a failure keeps one instance. A name shared by
several instances is refused; name one by its ID.

The tokens go straight into the Kubernetes Secrets, as when you type them in.
They are valid only at the control plane of the console that issued them, so
the data plane dials that one: a console other than a region's (a dev or
self-hosted console) points the install at its own control plane
(`global.controlPlane.domain`), and the summary shows it as `Connects:`.
A token Secret already in the namespace, say from an earlier install, is kept
and reported; `--replace-secrets` takes new tokens from the console instead.
The sign-in is saved in `~/.config/ntctl/credentials.json`, which only you can
read. It is renewed as needed until it expires or you run `ntctl logout`. Tokens
in the environment still take precedence.

This needs a console that offers CLI sign-in. Without one, `ntctl login` says so
and everything else works as described above.

### Headless installs

For an install with no browser, such as a CI job or a script, mint an install
token in the console and pass it instead of signing in:

```sh
NT_INSTALL_TOKEN=nti_... ntctl install --yes --domain platform.example.com \
  --registry-key registry-key.json
```

`--install-token nti_...` does the same as the variable. The token names the
organization and one private instance per product, so `--org` and
`--trustgate-instance` / `--trustguard-instance` do not apply.

- **Redeemed once you confirm.** ntctl checks the cluster and shows the summary
  first, and redeems the token only after you confirm (or with `--yes`). A run
  that stops before then leaves the token unused. A token the console refuses
  leaves nothing in the cluster.
- **Single-use and short-lived.** A token redeems once. If it was already used,
  has expired or was revoked, ntctl says so; mint a new one in the console.
  Running the same install again on the installed release redeems nothing.
- **The token chooses the products.** Without `--products`, the install keeps
  the products the token covers and leaves the others out. With `--products`
  (or `global.products` in your values), the token must cover every product
  named, or nothing is installed.
- **Which console.** The default is the EU console. A token minted in the US
  console needs `--region us`. `--app-url` names any other console, such as a
  dev or self-hosted one. The region also sets `global.saasRegion` when your
  values do not.

The tokens go into the same Secrets as when you type them in or sign in, and
the data plane dials the control plane the console names. Nothing from the
token is written to the saved values file. Without a sign-in, ntctl cannot
record the instances' endpoints in the console, so it prints them for you to
set there. The registry key still comes from `--registry-key`. An install token
applies to hybrid installs only: external and saas installs take no NeuralTrust
token.

### data-plane-api

data-plane-api, the TrustTest red-teaming and evaluation API, is opt-in in every
mode: a new install leaves it off unless you choose it. In hybrid, add
`dataPlane` to the products; in external and saas, answer yes to its question.
`--data-plane-api` (or `--data-plane-api=false`) answers it in any mode, and
`global.products.dataPlane` in your values does the same. TrustTest may change
or be removed in a future release.

Charts before 4.5.1 deployed data-plane-api in external and saas installs
unless `global.products.dataPlane` was `false`. When `ntctl upgrade` moves such
a release to 4.5.1 or later and its values never set the flag, it keeps
data-plane-api running by setting `global.products.dataPlane: true`, and says
so before you confirm. Installs made by ntctl already record the flag. Remove it
with `ntctl upgrade --remove-products dataPlane`.

## Deployment modes

`--mode` (or `global.deploymentMode` in your values, or the first question)
says where the control plane runs:

| Mode | This cluster runs | Tokens from NeuralTrust | Asks for |
|---|---|---|---|
| `hybrid` (default) | the data plane; NeuralTrust hosts the control plane | yes | PostgreSQL and Redis (shared by every service) |
| `external` | everything, with its own console; nothing leaves the cluster | no | the console's first admin |
| `saas` | a control plane, with its own console, that data planes elsewhere connect to | no | the console's first admin |

In external and saas installs every service has its own PostgreSQL role, so
your own PostgreSQL and Redis are configured with `-f`, following
`values-managed-datastores.yaml.example` in the chart repository. After a saas
install, ntctl prints the DNS records data planes dial (`databridge.`,
`agentgateway-configsync.`, `trustguard-configsync.`) and the steps to connect
one. The mode of an install cannot change in place.

The chart has a fourth mode, `dedicated`: one product's data plane, created by
a controller in a cluster that already runs that product's control plane.
ntctl does not install or change those releases, since their controller owns
their values and would put back anything ntctl changed. `ntctl status`,
`ntctl doctor` and `ntctl support-bundle` work on them: status shows the
config-sync endpoint the plane dials.

## Commands

| Command | What it does |
|---|---|
| `ntctl install` | Asks what it needs, checks the cluster, creates the Secrets, installs, and prints the DNS records. Run again on an existing install, it adds products |
| `ntctl upgrade` | Upgrades to the latest (or `--version`) chart, keeping the install's values: shows the release notes and every change first, stops on unsafe ones, rolls back if it does not become ready |
| `ntctl rollback` | Returns an install to an earlier revision (`--to N`), showing what changes first |
| `ntctl history` | The revisions of an install |
| `ntctl adopt` | Checks that an install made with plain `helm` can be managed with ntctl, changing nothing (`--chart` for air-gapped clusters) |
| `ntctl uninstall` | Removes an install; its volumes and generated credentials, and the Secrets ntctl created, are kept unless you pass `--delete-data` / `--delete-secrets` |
| `ntctl status` | Workload readiness, pods that need attention, and DNS records |
| `ntctl doctor` | Says what is wrong with an install and how to fix it (`--output json`); it also runs the [egress and datastore check](#egress-check) |
| `ntctl support-bundle` | Writes a redacted `.tar.gz` for NeuralTrust support |
| `ntctl preflight` | Runs the install or upgrade checks (`--for upgrade`, `--output json`, `--firewall`). It changes nothing, apart from the short-lived pod of the [egress and datastore check](#egress-check) when the namespace exists |
| `ntctl render` | Prints the manifests an install would apply, as `helm template` does; `--output-dir` also writes the values. Apply them with a tool that runs Helm hooks, or the secrets generator does not run |
| `ntctl secrets create` / `print` | Creates, or prints with their values, the Secrets the chart's secrets generator would make: for GitOps tools that skip hooks, and vaults (see [Generated credentials](#generated-credentials)) |
| `ntctl version` | The `ntctl` version, the latest chart version, and whether a newer `ntctl` is out |
| `ntctl login` / `logout` | Sign in to the console in the browser, or sign out and end the session |
| `ntctl auth status` | Who is signed in, to which console, and the selected organization |
| `ntctl orgs list` | The organizations you belong to |
| `ntctl config get` / `set org` / `set region` | Show or change the organization and region |
| `ntctl trustgate list` / `create <name>` | The organization's private TrustGate instances (`trustguard` for TrustGuard); a name already taken is refused |

Flags every command accepts:

- `--context`, `--kubeconfig`, `--namespace` (default `neuraltrust`), `--release` (default `neuraltrust-platform`).

Flags for `install`, `upgrade`, `preflight` and `render`:

- `-f values.yaml`: any chart value, as with `helm -f`. Repeat it to layer files.
  `-f -` reads the values from standard input. `install` and `upgrade` then
  need `--yes`, since they cannot ask for confirmation.
- `--domain`, `--platform`, `--products`. `--products` is for hybrid installs:
  external and saas installs run TrustGate and TrustGuard, so it is neither
  asked nor accepted there.
- `--data-plane-api`: deploy data-plane-api (TrustTest red teaming), opt-in in
  every mode. See [data-plane-api](#data-plane-api). On `upgrade`, `--products` only
  turns products on and the others keep their state; `--remove-products`
  turns products off. See [Adding or removing a product](#adding-or-removing-a-product).
- `--gateway <namespace>/<name>[:<listener>]`: expose the endpoints as Gateway
  API HTTPRoutes attached to that existing Gateway instead of Ingresses. The
  Gateway terminates TLS, and its DNS must cover the domain's names, including
  `*.llm.` and `*.mcp.`. Several installs can share one Gateway, each with its
  own `--domain`.
- `--operational-telemetry=true|false`: turn [operational telemetry](#operational-telemetry)
  on or off. Off by default on install; an upgrade without it keeps the
  install's setting.
- `--support-telemetry=true|false` and `--support-telemetry-region eu|us`: turn
  [support telemetry](#support-telemetry) on or off. Off by default on install;
  an upgrade without it keeps the install's setting.
- `--mode hybrid|external|saas`: where the control plane runs; see
  [Deployment modes](#deployment-modes).
- `--control-plane <domain>`: hybrid only. The control plane the data plane
  dials (`global.controlPlane.domain`), when it is not NeuralTrust's for the
  region: a self-hosted central control plane, or the one of the console your
  tokens come from. Tokens are valid only at the control plane whose console
  issued them; signed in, install sets this for you.
- `--version`: the chart version.
- `--chart`: a local chart directory or `.tgz`, for air-gapped clusters.
- `--ignore-capacity`: install even when the cluster is too small, as on a test
  cluster. Pods that do not fit stay Pending.

Values are layered like Helm's: generated defaults, then `-f` files, then
explicit flags such as `--domain`.

Run `ntctl <command> -h` for every flag.

## Upgrading

```sh
ntctl upgrade --dry-run     # what would change, then stop
ntctl upgrade
```

`upgrade` keeps the values you set when installing and takes everything else,
image tags included, from the new chart's defaults. Before it changes
anything:

1. It runs the preflight checks.
2. It shows the chart's release notes between your version and the target,
   from the chart's CHANGELOG and GitHub Releases. Releases with notes are
   shown, and those to read before upgrading are flagged. Past three such
   releases, each change is cut to one line, except in flagged releases.
   Releases with nothing beyond their commits, usually image updates, are
   named on one line.
   `--release-notes` prints every release in full, with its commits.
3. It asks the cluster to render the upgrade in a dry run. It lists every
   image version that changes, once per image, and every resource that is
   added, changed or removed (`--show-diff` for the full diff). Secret values
   are compared but never shown. A workload whose pod template changes only in
   an annotation or a label, such as a `checksum/` annotation that follows a
   Secret or ConfigMap, is listed with those keys as `pods restart`.
4. For a hybrid install, it names the control plane the data plane connects
   to. If you are signed in to the console of a different one, it tells you to
   add `--control-plane`, because tokens are accepted only by the control
   plane whose console issued them.

It stops, changing nothing, when the upgrade would need something Kubernetes
cannot do in place:

- a new selector on a Deployment, DaemonSet or StatefulSet;
- a new StatefulSet service name or volume template;
- a new storage class or access mode on a volume;
- removing a Secret, a volume or a StatefulSet, unless it carries
  `helm.sh/resource-policy: keep`: Helm leaves those in the cluster, and the
  diff lists them as kept, no longer managed. A removed Secret that nothing
  names does not stop it either: no other object of the installed or the new
  release mentions it, and no Gateway listener (`tls.certificateRefs`) or
  Ingress (`tls.secretName`) in the cluster serves it. The diff lists it as
  read by nothing. If the cluster's Gateways or Ingresses cannot be read, it
  still stops;
- removing a key from a Secret, even a kept one, that a workload of the new
  release still reads. A key nothing reads any more, or one that held an empty
  value, is listed as removed and does not stop it.

Pass `--allow-breaking` only when you accept that those resources are deleted
and recreated. If the upgrade does not become ready, the last working revision
is restored. After an upgrade, or a rollback, that left resources in the
cluster as kept, ntctl lists them with a `kubectl delete` command for each:
nothing else removes them, and a kept volume goes on holding its data.

When the release's newest revision failed, its manifest may never have been
applied, so `upgrade` and `rollback` compare with the cluster instead. Each
resource that revision changed counts as it applied it if the cluster holds
that version, and otherwise as the last working revision left it. The header
names the failed revision, and the release notes start from the chart that
last worked.

### ntctl and the helm CLI

ntctl applies the release server-side under its own field manager, `ntctl`,
whatever its binary is called. The `helm` CLI applies under `helm`, so a
`helm upgrade` of an install made with ntctl fails on every field it changes
(`conflict with "ntctl"`), and leaves a failed revision behind. `ntctl doctor`
names it. Change an ntctl install with ntctl only: `ntctl rollback` clears the
failed revision. To hand the install to Helm for good, run `helm upgrade` once
with `--server-side=true --force-conflicts`, and use Helm from then on.

The other way round, ntctl does not take over fields another tool applied
unless asked: once that tool no longer manages the install,
`ntctl upgrade --force-conflicts` takes them over. A Secret kept
(`helm.sh/resource-policy: keep`) after an uninstall still holds fields of
whichever tool wrote it; delete it before installing again.

An upgrade from a 3.x chart to 4.x keeps TrustGuard's firewall in the cluster.
Chart 4.0.0 moved the default to the NeuralTrust-hosted firewall, which needs a
`FIREWALL_JWT` the install never had, so ntctl writes
`global.firewall.deploy: true` into the release's values and says so before
you confirm. To move to the hosted firewall, pass in `-f`
`global.firewall.deploy: false` and `trustguard.firewall.jwtExistingSecret.name`
naming a Secret with its `FIREWALL_JWT`. `ntctl adopt` writes the same
`deploy: true` into the values file of a 3.x release, which renders exactly as
before on that chart.

An install whose chart still renders its generated credentials on every
upgrade, as charts before 3.7 did, is told when the target chart can move them
onto the secrets generator, unless it turned the generator off
(`global.secrets.generator.enabled: false`). `--secrets-generator` makes that move: the generator copies
every value in use into `platform-secrets` before the upgrade, and the Secrets
the chart rendered them in stay in the cluster, no longer read. ntctl never
makes the move unasked.

A rollback runs none of the chart's install or upgrade hooks, the secrets
generator among them. `ntctl rollback` therefore stops when the revision it
returns to reads a Secret that is no longer in the cluster, such as one of the
leftovers below deleted since.

When an install or upgrade did not become ready, `ntctl doctor` says why. Once
the cause is fixed, `ntctl upgrade` applies the failed revision again, even
when nothing in the values changed. An install or upgrade that was interrupted
(Ctrl+C, a lost connection) leaves the release locked: `ntctl rollback`
clears an interrupted upgrade, and `ntctl uninstall` an interrupted install.

### Adding or removing a product

```sh
ntctl upgrade --products trustguard --version <installed version> --dry-run
ntctl upgrade --products trustguard --version <installed version>
```

`--products` on `upgrade` turns the products it names on, and every other
product keeps running as it is. A product that already runs is left alone, so
naming one never removes another. `--version` keeps the installed chart; leave
it out to upgrade the chart in the same step.

The new product's token Secrets are created as `install` creates them: from
`NT_TRUSTGUARD_CONFIG_SYNC_TOKEN` and `NT_TRUSTGUARD_ENROLMENT_TOKEN` (or the
`NT_TRUSTGATE_*` pair), from the console when you are signed in, or asked for
with input hidden. To add a product with an install token, run
`ntctl install --products <product> --install-token nti_...` on the installed
release. Secrets already in place are kept, and a dry run asks for
no token. If the install's values name Secrets of their own for that product,
those names are kept and ntctl creates nothing for them.

To turn a product off, name it in `--remove-products`. Its workloads are
deleted; the upgrade lists them first and asks before applying.

```sh
ntctl upgrade --remove-products trustgate --version <installed version>
```

To go back later:

```sh
ntctl history
ntctl rollback            # the newest earlier revision that worked
ntctl rollback --to 3
```

An install made with plain `helm` needs no migration. `ntctl adopt` checks that
it re-renders exactly as deployed, then writes its values, without anything that
looks like a secret, to `neuraltrust-values.yaml`. It changes nothing in the
cluster, and later upgrades keep the release's own values and Secret names.

## Operational telemetry

With operational telemetry on, TrustGate and TrustGuard report their own
health: server spans, and request rate, errors and latency. What leaves the
cluster depends on the deployment mode:

- **hybrid** (the default): only a fixed list of health metrics, the one in the
  [support telemetry documentation](https://docs.neuraltrust.ai/neuraltrust/deployment/support-telemetry).
  The install's egress collector drops traces and anything off the list, and
  sends the rest with its enrolment credentials to the control plane the data
  plane dials. That is NeuralTrust, unless the data plane is attached to your
  own central control plane (`--control-plane`); then it goes there. Charts
  before 4.12.1 also sent traces.
- **external** and **saas**: traces and metrics go to the collector in your own
  cluster. Nothing leaves your environment unless you also turn on
  [support telemetry](#support-telemetry).

It is off unless you turn it on. We recommend turning it on in hybrid installs:
NeuralTrust support can then see the health of your gateway and help you
faster.

`ntctl install` asks, with No as the default; `--operational-telemetry=true` or
`=false` answers without the question. `ntctl upgrade` keeps the install's
setting. On a terminal, an upgrade of an install that never recorded a choice
asks once; with `--yes` or without a terminal it never turns it on.

To switch it on while troubleshooting, and off again afterwards, change nothing
else and stay on the installed chart version (`ntctl status` shows it):

```sh
ntctl upgrade --operational-telemetry=true  --version <installed version>
ntctl upgrade --operational-telemetry=false --version <installed version>
```

With plain `helm`:

```sh
helm upgrade neuraltrust-platform <chart> -n neuraltrust --version <installed version> \
  --reuse-values --set global.observability.operationalTelemetry=true
```

`ntctl status` and `ntctl doctor` show the current setting. The values file
ntctl saves records it as `global.observability.operationalTelemetry`.

## Support telemetry

Support telemetry sends NeuralTrust support a fixed list of TrustGate and
TrustGuard health metrics: request rate, errors, latency and uptime. It never
carries prompts, responses, tool payloads, traces, logs or anything that
identifies your users. The exact list, and the hosts to open, are in the
[support telemetry documentation](https://docs.neuraltrust.ai/neuraltrust/deployment/support-telemetry).
It needs a chart that has `global.observability.supportTelemetry`; on an older
chart ntctl refuses `--support-telemetry=true`, because the chart would ignore
it and send nothing.

- **external and saas**: the watchdog sends it over outbound TCP 443 to
  `databridge.*` and `telemetry.*` of the region you choose: `neuraltrust.ai`
  for `eu`, `us.neuraltrust.ai` for `us`. It authenticates with an enrolment
  token NeuralTrust support issues for your organization. In saas, the central
  cluster sends for every data plane attached to it; the data planes need
  nothing new.
- **hybrid**: it goes with [operational telemetry](#operational-telemetry),
  through the egress collector the install already has, to the control plane
  the data plane dials. There is no separate question, region or token.

`ntctl install` asks in external and saas, with No as the default. Saying yes,
or passing `--support-telemetry=true`, also settles:

- the region: `--support-telemetry-region`, else the one the values record,
  else the signed-in console's region, else asked. There is no default, so the
  metrics never go to a region you did not choose.
- the enrolment token: from `NT_SUPPORT_TELEMETRY_TOKEN`, else asked with input
  hidden, and stored in the Secret `neuraltrust-support-telemetry` under
  `ENROLMENT_TOKEN`. An existing Secret of that name is kept
  (`--replace-secrets` with the variable replaces it), and so is an enrolment
  your values already name.
- the watchdog: turned on (`watchdog.enabled: true`), since it is the sender.

Without a terminal it is never turned on unasked: without the flag it stays
off, and with it the region and token must come from the flag and the
environment. `ntctl upgrade` keeps the install's setting; only the flag changes
it. To switch it, stay on the installed chart version:

```sh
NT_SUPPORT_TELEMETRY_TOKEN=... ntctl upgrade --support-telemetry=true --support-telemetry-region eu --version <installed version>
ntctl upgrade --support-telemetry=false --version <installed version>
```

`ntctl render --support-telemetry=true` writes the same values; create the
Secret yourself. `ntctl status` and `ntctl doctor` show where it goes. The
values file ntctl saves records it under
`global.observability.supportTelemetry`.

## Egress check

A data plane dials out: its config-sync and DataBridge endpoints, and the
collector that sends telemetry. With [support telemetry](#support-telemetry)
on, the watchdog of an external or saas install dials NeuralTrust's DataBridge
and telemetry endpoints in the region you chose. ntctl checks that the cluster reaches them
from where the workloads run, not only from your machine. It starts one
short-lived pod in the namespace, `ntctl-egress-probe-*`, that dials each
address the release would dial and completes a TLS handshake with it. The pod
uses the release's settings:

- the proxy in `global.proxy`, with the chart's `NO_PROXY` additions;
- the CA bundle in `global.controlPlane.caSecretName` or `global.customCaCert`;
- `global.hostAliases`, `global.nodeSelector`, `global.tolerations` and
  `global.affinity`;
- the image registry and pull Secrets the chart uses.

When the console sends email, the pod also dials its provider:
`api.resend.com:443`, the Amazon SES endpoint of `global.email.ses.region`, or
the server in `global.email.smtp`. A mail server is dialed directly, as the
console does, not through `global.proxy`. With `global.email.smtp.secure:
false` only the connection is checked, not the STARTTLS that may follow. A mail
server in the cluster, or given by its IP address, is not checked.

The pod runs as non-root with a read-only root filesystem and no service
account token. It is deleted when the check ends, whatever the outcome.

`NT-PF-013` says at which step each address fails, with the fix for that step:

| Step | Meaning |
|---|---|
| `dns` | The cluster's DNS does not resolve the name |
| `tcp` | No connection: a firewall, NetworkPolicy, security group or missing NAT |
| `tls` | The certificate is refused: a TLS-inspecting proxy whose CA the chart is not given, or a name pointed at the wrong address |
| `proxy` | The proxy cannot be reached, or refuses the tunnel |
| `proxy-auth` | The proxy wants credentials, or refuses the ones in its URL |

An address that only support telemetry uses is a warning, not a failure: the
platform runs without it, and NeuralTrust receives no health metrics until it
is reachable. An address only email uses is a warning too: the console sends no
email until it is reachable. A central control plane's own addresses, which its console shows
in the install commands for hybrid data planes, are not checked: nothing in the
release dials them.

### Datastores

The same pod checks the PostgreSQL, Redis and ClickHouse the release connects
to when it does not run them itself (`global.postgresql.deploy: false`,
`global.redis.deploy: false`, `infrastructure.clickhouse.deploy: false`). ntctl reads each workload's settings from the
rendered manifest, so a value set for one service only is checked for that
service. For each datastore the pod resolves the name, connects, sets up TLS
as the workloads would, and logs in:

- PostgreSQL with the user, password and database the workloads use, and their
  `sslMode`;
- Redis with `AUTH` and `PING`, over TLS when `global.redis.tls` is set, with
  the CA in `global.redis.caSecret`;
- ClickHouse as DataCore and AlertEngine reach it, on the native port
  (`global.clickhouse.nativePort`), and as the telemetry collector does, with
  `SELECT 1` on the HTTP port (`global.clickhouse.httpPort`). Both use TLS
  when `global.clickhouse.tls` is `true`, a YAML boolean: the string `"true"`
  leaves TLS off. The services create their databases themselves, so none is
  checked.

The password is read inside the pod from the Secret the workloads read it
from; ntctl never reads it, and no output shows it. A login with a cloud IAM
token (`global.postgresql.authMode: iam` or `global.redis.authMode: iam`) is
checked up to TLS only, because only the workloads' own identity can mint the
token; the result says so.

`NT-PF-014` names the datastore, the step, the error from the server, the
Secret the password came from and the workloads that use it:

| Step | Meaning |
|---|---|
| `config` | A setting is missing or invalid, such as the port |
| `dns`, `tcp` | As above |
| `tls` | The TLS settings do not match the server: `sslMode`, `global.redis.tls`, `global.clickhouse.tls`, or a CA the pod cannot verify the certificate with |
| `auth` | The server refuses the user or the password |
| `database` | The login works, but the database does not exist or the user may not use it |
| `server` | The server answers with something else, such as an error or a protocol it does not speak |

### When the check runs

`ntctl install` runs the check after it creates the namespace and Secrets,
and before Helm installs anything. When an address cannot be reached or a
datastore refuses the login, it stops: nothing is installed, and the
namespace and Secrets are kept for the next run. `ntctl upgrade` runs it
after it writes any Secret and before Helm upgrades: a failure leaves the
release as it was. `--dry-run` creates nothing, so it does not
run the check: it names what it left out. For an upgrade,
`ntctl preflight --for upgrade` with the same values and `--support-telemetry`
flags checks it before you upgrade. `ntctl preflight` runs the check when the namespace and its pull
Secret already exist, and `ntctl doctor` runs it for the installed
release. A check that cannot run, such as an image that does not pull, is a
warning and the command goes on.

The pod runs ntctl's own image, `ntctl:v<version>`, from the registry the chart
pulls from: NeuralTrust's, or `global.imageRegistry` when you mirror the
images. Mirror it along with the platform's images. If the image cannot be
pulled, the check is a warning and the install goes on. To use another image,
pass `--egress-probe-image`; to skip the check, pass `--egress-probe=false`.

### Installs without ntctl

A release installed with plain Helm, Flux or Argo CD can run the same check
as a hook: set `global.preflight.enabled: true` in the chart's values. Before
each install or upgrade, a Job runs ntctl's image with the workloads the chart
renders and the Secret keys they read. It plans the endpoints and datastores
as `ntctl preflight` does and prints the same report. A failure stops the
install or upgrade before anything changes; read it with
`kubectl logs job/neuraltrust-platform-preflight`. The chart's CI checks that
the hook plans exactly what `ntctl preflight` plans for every documented
install shape. Installs made with ntctl need no hook: ntctl runs the check
itself.

## When something is wrong

```sh
ntctl doctor
```

`doctor` works on any install, including one made with plain `helm`. It checks
the release against the cluster: storage, ingress, and every Secret the deployed
manifest reads. Then it looks at what is failing at runtime, and gives a code
and a fix for each finding:

| Code | Finding |
|---|---|
| `NT-DR-001` | The release failed, or an install or upgrade was interrupted. When ntctl or Helm was stopped mid-change (Ctrl+C, a closed terminal, a cancelled CI job), it says so and gives `ntctl upgrade` to finish, or `ntctl rollback` to return to the last working revision |
| `NT-DR-010` | Images do not pull, grouped by cause: credentials refused, image or tag missing, registry unreachable |
| `NT-DR-011` | A container cannot start because a Secret or ConfigMap is missing; for one the secrets generator writes, it says why the generator did not run |
| `NT-DR-012` | A container keeps crashing; its last log lines are shown, or, when it wrote none, its exit code and reason. A crash that `NT-DR-014` already explains is not reported twice |
| `NT-DR-013` | Pods cannot be scheduled, with the scheduler's reason |
| `NT-DR-014` | A container was killed for exceeding its memory limit |
| `NT-DR-015` | A container runs but never becomes ready; the probe's failures and the container's last errors are shown, with a fix for causes it recognises (a config-sync token from another control plane, refused database or Redis credentials, with the Secret that holds them, an untrusted certificate). A refused config-sync token is either wrong or from another control plane; the fix covers both |
| `NT-DR-016` | A Job, ReplicaSet, StatefulSet or DaemonSet cannot create its pods because admission refuses them: an OpenShift SecurityContextConstraint (with the service account and the `oc adm policy` command that unblocks it) or the namespace's Pod Security level |
| `NT-DR-020` | A volume is not bound |
| `NT-DR-021` | A Job failed, such as a database bootstrap hook; its last log lines are shown |
| `NT-DR-022` | Ingresses have no address yet |
| `NT-DR-023` | HTTPRoutes are not accepted by their Gateway, with the controller's reason |
| `NT-DR-024` | Information: Secrets earlier chart versions left that nothing reads any more, with the command that deletes them. Upgrades keep them on purpose; deleting them is optional |
| `NT-DR-025` | `platform-secrets` is rendered by the chart and applied by Argo CD (or another tool that renders without reading the cluster), so every hard refresh generates new signing and encryption keys. It gives the fix for the install's shape and points at the recovery steps |
| `NT-DR-026` | OpenShift Routes are not admitted by a router, with the router's reason |
| `NT-DR-027` | A running container's log shows PostgreSQL or Redis refusing its login (some services only warn and carry on without that store), with the Secret that holds the password |
| `NT-PF-*` | The preflight checks, against what is deployed. `NT-PF-009` warns about LoadBalancer Services that get a public address on AWS, Azure or GCP, `NT-PF-011` about a console admin password set in the values, which Helm keeps in the release history, `NT-PF-012` checks that GPU workers' nodes advertise enough `nvidia.com/gpu` slots, `NT-PF-013` is the [egress check](#egress-check), and `NT-PF-014` its [datastore check](#datastores) |

Set `NTCTL_DEBUG=1` on any command to print Helm's own log to standard error.

If you need help, send NeuralTrust support a bundle:

```sh
ntctl support-bundle
```

The bundle is a `.tar.gz` holding:

- the doctor report and versions;
- the release's values, manifest and history;
- the namespace's resources and events;
- node capacity;
- the last 500 lines of each container's log (`--log-lines`).

It never includes a Secret's value; only Secret and key names. Passwords,
tokens, keys, connection strings and JWTs are replaced with `[REDACTED]` in
values, ConfigMaps, environment variables and logs. Any text equal to a
credential stored in a Secret of the namespace is masked wherever it appears.
The `README.md` inside lists every rule. Look through the archive before
sending it:

```sh
tar -tzf ntctl-support-*.tar.gz
```

## Starting over

```sh
ntctl uninstall                                  # asks you to type the namespace
ntctl uninstall --yes --delete-data --delete-secrets
```

`uninstall` removes the release and every resource it manages. Your volumes,
the Secrets holding the install's generated credentials (`platform-secrets`, its
TLS Secrets, and those the chart keeps on purpose), and the Secrets ntctl
created stay unless you ask, and so does the namespace. `--delete-data` deletes
the volumes and the generated credentials together, since those keys decrypt
what the volumes hold.
Private TrustGate and TrustGuard instances stay in the console; delete them
there if you no longer need them.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error |
| 2 | Unknown command |
| 3 | Checks failed (`preflight` or `doctor`); nothing was changed |
| 4 | No release in the namespace (`doctor`, `status`): check `--namespace` and `--release` |

## Building

```sh
make build   # bin/ntctl
make test
make lint
```

`make test-e2e` installs on a real cluster, such as a local
[kind](https://kind.sigs.k8s.io/) cluster, against an in-memory console:

```sh
kind get kubeconfig --name kind > /tmp/kind.kubeconfig
NTCTL_E2E_KUBECONFIG=/tmp/kind.kubeconfig make test-e2e
```

## License

[Apache 2.0](LICENSE)
