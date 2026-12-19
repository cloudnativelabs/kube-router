# Developer's Guide

For basic guidelines around contributing, see the [CONTRIBUTING](/CONTRIBUTING.md) document.

## Prerequisites

- Go 1.25+ (see [go.mod](/go.mod) for the exact version)
- Docker (builds run inside containers by default), 28.0 or newer for the NetworkPolicy e2e suite
- Make

## Building

All dependencies are managed as Go modules. To build:

```bash
make kube-router
```

By default, builds run inside Docker for consistency. To build locally:

```bash
BUILD_IN_DOCKER=false make kube-router
```

(Adding `BUILD_IN_DOCKER=false` will work for most other steps that utilize docker as well)

### Building a Docker Image

```bash
make container
```

This compiles kube-router and builds a Docker image tagged with the current branch and architecture.

### Pushing a Docker Image

```bash
make push
```

By default this pushes to the official `cloudnativelabs/kube-router` Docker Hub repository which most users will likely
not have access to.
Push to a different registry by setting image options:

```bash
make container IMG_FQDN=quay.io IMG_NAMESPACE=youruser IMG_TAG=custom
```

### Multi-Architecture Builds

Specify the target architecture with `GOARCH`:

```bash
GOARCH=arm64 make kube-router
GOARCH=s390x make container
```

Supported architectures: amd64 (default), arm64, arm, s390x, ppc64le, riscv64.

## Testing

kube-router has five levels of testing. The first four each have their own Makefile target, while the cloud e2e
pipeline is a script, and the last column says where each one runs in CI:

| Level | Target | Scope | Runs in CI on |
|-------|--------|-------|---------------|
| Unit | `make test` | Pure Go, no root, no kernel, mocked interfaces | Every PR and push (`ci.yml` checks phase) |
| Privileged | `make test-privileged` | Real netlink/netns calls, needs root | Not wired into CI yet; run locally |
| nftables integration | `make test-integration` | Real `nft` + kernel, no Kubernetes API | Every PR and push |
| NetworkPolicy e2e | `make e2e-netpol` | Full kube-router deployed to a Kind cluster | Every PR and push, 4-way matrix |
| Cloud e2e | `hack/e2e-cloud.sh` | Upstream `[sig-network]` suite on kops clusters in AWS | Weekly, or on request |

Canonically, the inner development loop is `make gofmt-fix && make lint && make test-pretty`, and that's
also the first CI gate: the checks phase of [ci.yml](/.github/workflows/ci.yml) runs lint, unit tests, and a
binary build on every PR and push, and the container build and release phases only run after it passes.
The integration and e2e levels live in [ci-e2e-netpol.yml](/.github/workflows/ci-e2e-netpol.yml), which
also triggers on every PR and push: integration tests run bare on the runner (`BUILD_IN_DOCKER=false`
under sudo), while the e2e job fans out across a `{iptables, nftables} x {default-deny on, off}` matrix.
The slow e2e lifecycle specs (controller restart, chain GC) are gated behind `E2E_LONG`, which CI sets only
on push, tag, and manual dispatch - never on PRs - so PR feedback stays fast while merges to `master`,
version branches, and release tags get the full regression coverage.

Currently the privileged tests are the one level you have to remember to run yourself when touching
netlink-heavy code (`pkg/routes`, for example), since CI doesn't run them anywhere yet.

If you want to run every host-local level in one shot, `make test-all` chains the unit, privileged, and
integration targets. The e2e suite is deliberately not part of it, since it stands up a Kind cluster, but
`make e2e-netpol-all` runs the whole e2e matrix (slow lifecycle specs included) on fresh clusters, as many
at once as your machine has room for. `make prep-release` runs both.

### Unit Tests

Run the full unit test suite:

```bash
make test
```

Or with formatted output (easier to understand for humans, uses `gotestsum`):

```bash
make test-pretty
```

### Privileged Tests

A few tests (netlink, netns) need root to run, so they're excluded from `make test` and live in
`*_privileged_test.go` files behind the `privileged` build tag. They run in a privileged container by
default:

```bash
make test-privileged
```

### nftables Integration Tests

The nftables backend of the NetworkPolicy controller has integration tests
(`pkg/controllers/netpol/npc_nftables_integration_test.go`) that exercise it against the real `nft` binary
and kernel via netlink, with no Kubernetes API server involved. They're behind the `integration` build tag,
so `make test` skips them. By default they run in a privileged container that has `nftables` installed:

```bash
make test-integration
```

If you'd rather run them bare, you'll need root (or `CAP_NET_ADMIN`), `nft` 1.0.1 or newer, and a 5.2+
kernel. The tests skip themselves gracefully when nftables isn't usable:

```bash
BUILD_IN_DOCKER=false make test-integration
```

Each test creates an isolated, uniquely named nftables table and deletes it via `t.Cleanup`, so no kernel
state leaks between tests, even on failure. Because they talk to the real kernel, be sure to run them on a
Linux machine (or let the default in-Docker mode handle that for you).

### NetworkPolicy e2e Tests

The NetworkPolicy e2e suite runs against a local dual-stack Kind cluster and only needs `docker` 28.0 or newer,
since it loads images with `docker save --platform`. The harness downloads its own copy of `kind` into `_output/`
instead of using whatever is on your `PATH`, and takes the kind version and node image from `KIND_VERSION` and
`KIND_NODE_IMAGE` in [ci-e2e-netpol.yml](/.github/workflows/ci-e2e-netpol.yml), so local runs and CI always use the
same pair. A full run builds the image, creates the cluster, deploys kube-router, and runs the suite:

```bash
make e2e-netpol E2E_LONG=1 BACKEND=nftables DEFAULT_DENY=true
```

The cluster has a control plane and two workers. The suite puts servers on one worker and clients on the other,
so nearly every spec exercises cross-node traffic (including the pod routes kube-router learns over BGP), while
a couple of specs repeat with the clients on the server's node so that the same-node bridge path stays covered.

The suite runs specs in parallel via the ginkgo CLI. In order of precedence, the knobs you'll want are:

- **`BACKEND`** - `iptables` - Which netpol backend to deploy (`iptables` or `nftables`).
- **`DEFAULT_DENY`** - `false` - Deploy kube-router with `--netpol-default-deny=true`; the 10 default-deny
  specs skip without it.
- **`E2E_LONG`** - `NO_DEFAULT_SET` - Set to `1` to run the slow lifecycle specs (controller restart, chain
  GC).
- **`E2E_PROCS`** - `4` - Ginkgo parallel processes. The default matches free GitHub runners; set `1` for a
  fully serial run.
- **`E2E_FOCUS`** / **`E2E_SKIP`** - `NO_DEFAULT_SET` - Regexes passed to ginkgo `--focus` / `--skip` so you
  can run a single spec instead of the whole suite.
- **`E2E_SERVICE_REFUSAL`** - `NO_DEFAULT_SET` - Set to `true` to run the spec that expects kube-proxy to refuse
  connections to a Service without endpoints.
- **`E2E_NETPOL_BENCH`** - `standard` - `netpol-only` keeps kind's CNI, uses kube-router for policy only and runs just
  the refusal spec, which can't pass on the standard bench while kube-proxy uses iptables.
- **`E2E_NETPOL_DEFER_ACCEPT`** - `NO_DEFAULT_SET` - Set to `true` to deploy kube-router with `--netpol-defer-accept`.
- **`E2E_KUBE_PROXY_MODE`** - `iptables` - kube-proxy mode of the kind cluster (`iptables` or `nftables`).

Because a given deployment is either default-deny or not, and either iptables or nftables, covering every spec
takes four runs with different combinations (any spec whose gate isn't met reports as skipped, not failed).
`make e2e-netpol-all` does all four for you with `E2E_LONG=1`, building the image once and giving each
combination its own fresh cluster:

```bash
make e2e-netpol-all
```

A suite takes about two and a half minutes, and the matrix runs as many of them at once as your machine has
room for, writing each one's log to `_output/e2e-matrix/`. It sizes that from the CPUs and memory docker can use
and from `fs.inotify.max_user_instances`, which is usually the tightest of the three. Each suite's three kind
nodes hold about 90 inotify instances at peak, and they all count against root's limit, which a lot of distros
leave at 128. That's room for exactly one suite, so the matrix takes about 10 minutes. If you raise the limit the
way kind's [known issues](https://kind.sigs.k8s.io/docs/user/known-issues/#pod-errors-due-to-too-many-open-files)
suggest, all four can run together:

```bash
sudo sysctl fs.inotify.max_user_instances=512
```

Set `E2E_PARALLEL` to override how many suites run at once.

When you're iterating on a failing spec (this works equally well for a human or an AI agent, since nothing
in the loop needs sudo), keep the cluster alive and rerun just the tests:

```bash
# once, to stand the cluster up and keep it around
SKIP_CLEANUP=1 make e2e-netpol BACKEND=nftables DEFAULT_DENY=true

# rebuild + reload + restart kube-router, only needed if you changed kube-router code
hack/e2e-netpol.sh refresh

# rerun a single spec by name
E2E_LONG=1 BACKEND=nftables E2E_FOCUS='chain GC' hack/e2e-netpol.sh run-tests

# when you're done
hack/e2e-netpol.sh delete-cluster
```

### Cloud e2e Tests

The cloud e2e pipeline runs the upstream Kubernetes `[sig-network]` e2e suite against kube-router on real kops
clusters in the CI AWS account, one cluster per NetworkPolicy backend, and publishes the results to
[its results site][e2e-cloud-site]. [hack/e2e-cloud.sh](/hack/e2e-cloud.sh) does all of the work, one subcommand per
step, and [ci-e2e-cloud.yml](/.github/workflows/ci-e2e-cloud.yml) runs those same subcommands, so you can run exactly
what CI runs from your own machine.

To run it against the CI account, your AWS CLI config needs a `kube-router` SSO session and a
`kube-router-ci-integration` profile that assumes the pipeline's own role, `kube-router-integration`, which gives
`OrgAdmin` holders exactly the permissions CI gets. If you don't have that access or that setup, ask a maintainer for
both. Beyond the `aws` CLI to sign in with, it needs `go`, `git`, `curl`, `ssh-keygen`, `jq`, and `kubectl` (plus
`gzip` for `publish` and `index`), but no sudo, since `install-tools` puts pinned copies of kops and kubetest2 in the
run's work dir under `_output/e2e-cloud/`. A run is the subcommands in order, something like the following:

```bash
# Sign in once per session (opens a browser for MFA), since the profile chains from that sign-in
aws sso login --sso-session kube-router

# Pick a RUN_ID nobody else uses, and keep it for every step of this run
export AWS_PROFILE=kube-router-ci-integration BACKEND=nftables RUN_ID=alice-1

hack/e2e-cloud.sh install-tools
hack/e2e-cloud.sh up
hack/e2e-cloud.sh deploy
hack/e2e-cloud.sh test
hack/e2e-cloud.sh collect

# Always last, and always run it, even when a step above failed
hack/e2e-cloud.sh down
```

`up` creates the cluster (an on-demand control plane and six spot workers in whichever of three zones have spot
capacity) and waits for it to validate, giving up unless at least four workers come up across at least two zones,
`deploy` points kube-router's DaemonSet at the image under test by digest, and `test` runs the suite.
`collect` then writes `results/summary.json` (and the JUnit, when the suite wrote one) and prints the summary, whose
status is `pass`, `fail` (a deploy that failed, or a spec that failed and isn't on the expected failures list), or
`infra-failure` (something outside kube-router went wrong, like a cluster that never came up or a spot worker that went
away during the suite). The cluster stays up between steps, so you can rerun `deploy` with another image or `test` with
a narrower `E2E_FOCUS` as often as you like. `down` is fine to run when there's no cluster, and since the cluster costs
money until it's deleted, be sure to run it whatever happened before it. `publish` and `index` update the public
results site, which is CI's job, so a local run normally skips them.

The variables you'll actually set are the following, and the script's header documents the rest:

- **`AWS_PROFILE`** - `NO_DEFAULT_SET` - The AWS credentials kops and kubetest2 use, `kube-router-ci-integration` for
  the CI account.
- **`RUN_ID`** - `$GITHUB_RUN_ID` - Lowercase letters, digits, and dashes, like your name and a number. The cluster is
  named `e2e-<RUN_ID>-<BACKEND>.k8s.local`, so two runs that share a `RUN_ID` delete each other's clusters, and every
  subcommand but `install-tools` and `index` refuses to run without one.
- **`BACKEND`** - `iptables` - Which netpol backend to test (`iptables` or `nftables`). Each backend gets a cluster
  and a work dir of its own.
- **`KUBE_ROUTER_IMAGE`** - `cloudnativelabs/kube-router-git:master` - What `deploy` runs, either a Docker Hub
  `repo:tag`, which it resolves to a digest once, or a `repo@sha256:...` digest from any registry.
- **`KUBE_ROUTER_COMMIT`** - this checkout's `HEAD` - The commit the image was built from, which `collect` records in
  `summary.json`, so set it when the image didn't come from your checkout's `HEAD`.
- **`KUBECONFIG`** - `<work dir>/kubeconfig` - kops writes the cluster's admin credentials into it, so the script
  refuses `~/.kube/config` or a list. If your shell already exports one, give each run a file of its own.
- **`E2E_ADMIN_ACCESS`** - this machine's public IPv4 address - The one IPv4 address that `up` opens the cluster's
  API, SSH, and NodePorts to. Set it when that lookup fails or finds the wrong address.
- **`KOPS_VERSION`** / **`KUBERNETES_VERSION`** - the pins in `ci-e2e-cloud.yml` - The kops version that builds the
  cluster and the Kubernetes version it runs, which can't be newer than kops's own minor version (`up` checks).
- **`E2E_FOCUS`** - `\[sig-network\]` - A regex for the specs `test` runs, so that you can narrow it down to one spec
  while you iterate.
- **`E2E_SKIP_EXTRA`** - `NO_DEFAULT_SET` - More specs to skip, a regex added to the default skips with a `|`, while
  `E2E_SKIP` replaces the defaults entirely.

Two files in `hack/e2e-cloud/` decide which specs run and which failures count.
[skips.txt](/hack/e2e-cloud/skips.txt) has the specs that can't run usefully on these clusters at all, like the ones
upstream tags `[Slow]`, `[Serial]`, `[Disruptive]`, or `[Flaky]`, kube-proxy's own specs, and the IPv6 and dual-stack
specs on these IPv4-only clusters. It's one Go regex per line, which `test` joins with `|` into the suite's skip regex.
[expected-failures.txt](/hack/e2e-cloud/expected-failures.txt) has the specs that do run but fail today, in four
sections: valid failures, kube-router gaps, suspected kube-router bugs, and suspected flakes. Each entry is a spec's
exact JUnit testcase name, `[It]` included and copied from `junit_01.xml` rather than retyped, optionally preceded by
`flaky`, a backend, or both, in that order, for example:

```text
[It] [sig-network] Topology Hints should distribute endpoints evenly
flaky iptables [It] [sig-network] Services should be able to up and down services
```

A listed failure doesn't fail the run, but any failure that isn't listed does, and an entry with a backend only covers
that backend. A listed spec that passes shows up as an unexpected pass in `summary.json`, the GitHub job summary, and
the results site, without failing anything. That's a reason to revisit the entry rather than proof that it's fixed, so
check that the pass holds up before you take the entry off the list. `flaky` entries are the exception, since their
failures never count and their passes aren't flagged. As for which file to edit, a spec that can never pass here, or
isn't worth running here, goes in `skips.txt`, while one that should pass once kube-router or the environment changes
goes in `expected-failures.txt`, so that its first pass gets noticed. Either way, give it a comment saying why, and for
an expected failure, the evidence and what would let it come off.

CI runs it once a week, early Saturday morning US Central time, against master's published image with both backends
and the pinned versions. A maintainer can also dispatch `ci-e2e-cloud.yml` from `master` (the only branch its AWS
environment allows) at any time, either from the Actions tab or with `gh`, something like the following:

```bash
gh workflow run ci-e2e-cloud.yml -R cloudnativelabs/kube-router \
  -f git_ref=pull/1234/head \
  -f backends=nftables
```

Every input is optional: `git_ref` (a branch, tag, commit, or `pull/<number>/head` to build into an image, which the
workflow pushes to the CI account's ECR repository, or empty for master's published image), `kubernetes_version` and
`kops_version` (empty for the pins), `backends` (`both`, `iptables`, or `nftables`), `skip_extra` (the
`E2E_SKIP_EXTRA` regex), and `pr` (which only goes in the run's name). Only the image under test comes from `git_ref`,
and the workflow and the script always come from `master`. Runs go one at a time, the weekly one included, and GitHub
cancels a waiting run when another one queues up behind it.

The easiest way to test a pull request is to comment `/e2e-cloud` on it as the comment's first line, followed by
`iptables` or `nftables` if you only want to test that backend.
[ci-e2e-cloud-comment.yml](/.github/workflows/ci-e2e-cloud-comment.yml) then waits for the rest of CI (lint, unit
tests, the build, the Kind e2e, and anything else that runs on the pull request's head commit) to pass, and once it
has, dispatches `ci-e2e-cloud.yml` with that commit as `git_ref` and replies with a link to the run. If any of CI fails,
the pull request gets a new commit while it waits, or CI still hasn't finished after two hours, it replies with why and
doesn't start anything, so comment again once that's sorted out. Only comments from someone with write access to the
repo count, and it ignores anyone else's apart from a line in its log. The commit is whatever the head was when you
commented, and every reply names it, so if it's one you haven't reviewed, cancel the run. As with any
`git_ref` run, only kube-router's image comes from the pull request, while the DaemonSet around it (its RBAC,
arguments, and the like) comes from kops's `networking.kuberouter` addon, so a pull request that changes those won't
get tested with its changes.

**Note:** A `git_ref` run, `/e2e-cloud` included, runs that ref's kube-router on the e2e AWS account's clusters' nodes,
with those nodes' AWS roles, so be sure to review a fork's pull request before you start one.

Each backend's job ends with a short summary of its result, and every published run shows up on
[the results site][e2e-cloud-site] with its `summary.json`, plus its JUnit when the suite got far enough to write one.
A `git_ref` run, `/e2e-cloud` included, also gives the commit it tested an `e2e-cloud (<backend>)` status for each
backend, pending while it runs and then that backend's result, linking to its job, so the results show up with the
rest of a pull request's checks.

Job logs in a public repo are public, so CI runs the script in quiet mode, where each step only prints which
subcommand ran and whether it worked, apart from `collect`'s summary. When a CI run fails in a way the JUnit doesn't
explain, the answer is to rerun the same steps locally, where you get the full output. A local run only shares CI's
defaults, though, so copy `BACKEND`, `KUBE_ROUTER_IMAGE` (the full image, by digest), and `E2E_SKIP_EXTRA` from the
`env:` header of any step in that backend's `e2e-cloud` job log, which has them even when the run failed early, and
`KOPS_VERSION` and `KUBERNETES_VERSION` from that run's `summary.json`, which always records the versions it used.
`summary.json` only has the image digest once `deploy` has patched the DaemonSet, which is why the image comes from the
log instead.

`KOPS_VERSION` and `KUBERNETES_VERSION` are pinned in the top-level `env` block of `ci-e2e-cloud.yml`, and the script
reads its defaults from there, so local runs and CI use the same pair by default. `make update-deps` only moves each
one to the latest patch within its constraint (`kops` and `kubernetes`) in
[versions.lock.yaml](/build/dependency-updater/versions.lock.yaml), and the two constraints move together, since kops
only supports Kubernetes up to its own minor version. So a new kops minor version is a deliberate change: move both
constraints, do a dispatch run, and recheck the CI role's IAM permissions and the permissions boundary on kops's roles,
which are both sized for what the current kops version does. `make update-deps` also moves `KOPS_LINUX_AMD64_SHA256`
and `KOPS_COMMIT` with `KOPS_VERSION`, which pin the kops binary CI downloads and the commit kubetest2 gets built from,
and `install-tools` checks both (the binary on linux/amd64) whenever `KOPS_VERSION` is the pinned one.

`collect` decides a run's status from a few lines of `junit_01.xml` rather than parsing all of it, so if you change how
it does that, be sure to run `hack/e2e-cloud/test-collect.sh`. It runs `collect` against the trimmed JUnit files in
`hack/e2e-cloud/testdata/collect/`, checks the status and reason each one gets, and only needs `jq`.

[e2e-cloud-site]: https://d17ytqjn3lbc16.cloudfront.net

## Linting and Formatting

Check formatting:

```bash
make gofmt
```

Auto-fix formatting:

```bash
make gofmt-fix
```

Run all linters (golangci-lint + markdownlint):

```bash
make lint
```

## Mock Generation

When modifying interfaces that have associated mocks, regenerate them:

```bash
make gomoqs
```

Or regenerate a specific mock:

```bash
make pkg/controllers/proxy/linux_networking_moq.go
```

## Commit Messages

This project uses [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
Every commit message should follow the format `<type>(<scope>): <description>`.

Common types: `feat`, `fix`, `doc`, `test`, `build`, `chore`, `fact` (refactor).

The following scope abbreviations are used for the main controllers:

- **NSC** -- Network Services Controller (`pkg/controllers/proxy/`)
- **NRC** -- Network Routes Controller (`pkg/controllers/routing/`)
- **NPC** -- Network Policy Controller (`pkg/controllers/netpol/`)

Examples:

```text
feat(gobgp): add kube_router_bgp_peer_info metric
fix(aws.go): load region before attempting to assume a role
test(NSC): add comprehensive TCPMSS unit tests
```

## Development Workflow

```bash
git checkout -b feature_x

# Make changes...

make clean
make gofmt-fix
make
```

Run `make help` for a full list of available targets.

## Release Workflow

See [RELEASE.md](/RELEASE.md) for more information.

## Dependency Management

kube-router uses Go modules. See the
[upstream documentation](https://go.dev/blog/using-go-modules) for more information.
