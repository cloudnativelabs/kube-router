#!/usr/bin/env bash
# hack/e2e-cloud.sh - Drive the upstream Kubernetes [sig-network] e2e suite against kube-router on a cloud cluster.
#
# CI runs one subcommand per step, and you can run the same ones from your own machine.
#
# Subcommands (pass exactly one as the first argument):
#   install-tools    Install pinned copies of kops, kubetest2, the kubetest2 kops deployer, and the kops tester into
#                    the work dir. Running it again only installs what's missing.
#   up               Create the cluster with kubetest2 kops --up and wait until it validates: one on-demand
#                    m7i.4xlarge control plane node and one group of six spot workers that can land in any of three
#                    zones, with API, SSH, and NodePort access limited to E2E_ADMIN_ACCESS. After validation, it gives
#                    the workers up to 10 minutes to all be Ready, and fails unless at least 4 are, across at least 2
#                    zones. It stops if the state store already has a cluster by that name, but that's a check rather
#                    than a lock, so every run needs a RUN_ID of its own.
#   deploy           Point the cluster's kube-router DaemonSet at KUBE_ROUTER_IMAGE by digest, add
#                    --use-nftables-for-netpol=true for nftables, and wait until every kube-router pod is Ready and
#                    runs that digest. It records what it deployed in <work dir>/image.json, and running it again
#                    doesn't add the flag twice.
#   test             Run the upstream [sig-network] e2e suite with kubetest2, using the test package for the Kubernetes
#                    version the cluster reports, and write its JUnit to <work dir>/artifacts/junit_01.xml. It records
#                    the worker nodes before and after the suite, its version, its exit code, and any focus or skips
#                    that narrowed it in <work dir>/test, so that collect can tell a reclaimed spot worker from a real
#                    failure, and a narrowed run from a full one. It succeeds whenever the suite runs to the end and
#                    writes its JUnit, even if specs fail, since collect decides what fails the run. Every PROVIDER
#                    shares it, since it only needs the kubeconfig, apart from how it launches the suite (kops has a
#                    kubetest2 tester of its own).
#   collect          Write <work dir>/results with nothing in it but junit/junit_01.xml and a summary.json describing
#                    the run, so that it can be published as is, and print the summary. Checked in this order, the
#                    status is infra-failure when up failed or deploy never finished, fail when deploy failed before
#                    test could run, infra-failure when test wrote no complete JUnit or worker records, the suite was
#                    cut short or never got past its setup, or a worker went away during it, fail when deploy failed
#                    or a spec failed that isn't in hack/e2e-cloud/expected-failures.txt, infra-failure when the
#                    suite's teardown failed, and pass otherwise. It never talks to the cluster or AWS, and it
#                    succeeds whenever it writes summary.json.
#   publish          Upload collect's results to runs/<time>-<RUN_ID>-<BACKEND>/ in E2E_RESULTS_BUCKET, where <time>
#                    is when collect finished (like 2026-12-04T080617Z), then do what index does. It refuses when
#                    collect didn't write a summary.json, and it never deletes anything.
#   index            Rebuild index.json from every runs/*/summary.json in E2E_RESULTS_BUCKET, upload it along with
#                    hack/e2e-cloud/index.html, which renders it, and have CloudFront drop its cached copy of the page.
#   down             Delete the cluster with kubetest2 kops --down, or with kops itself if that fails, and fail if
#                    the cluster may still exist. It's fine to run when there's no cluster, so CI always runs it.
#
# Environment variables (all optional):
#   PROVIDER              kops                  What builds the cluster (default: kops, the only one so far)
#   BACKEND               iptables | nftables   (default: iptables)
#   RUN_ID                id                    Lowercase letters, digits, and dashes. The cluster is named
#                                               e2e-<RUN_ID>-<BACKEND>.k8s.local, since the CI account's role only
#                                               allows clusters named e2e-*, so two runs that share a RUN_ID delete
#                                               each other's clusters. Pick one nobody else uses, and use it for
#                                               every phase of that run and nothing else (default: $GITHUB_RUN_ID,
#                                               and up and down won't run without one, while install-tools falls
#                                               back to "local")
#   E2E_WORK_DIR          path                  Where everything a run writes goes: tools, logs, kubetest2's
#                                               artifacts and run dir, the e2e test package, the cluster's SSH key,
#                                               and the kubeconfig unless you set one. Its path can't have
#                                               whitespace, since kops's tester hands the suite paths under it in
#                                               an unquoted list of flags
#                                               (default: _output/e2e-cloud/<RUN_ID>-<BACKEND>, so that both
#                                               backends can run at once)
#   E2E_QUIET             true | false          Write each subcommand's output to <work dir>/logs/<subcommand>.log
#                                               and only print which one ran and whether it succeeded, since job logs
#                                               in a public repo are public (default: $GITHUB_ACTIONS, or false)
#   E2E_ADMIN_ACCESS      a.b.c.d[/32]          The one IPv4 address that up limits the cluster's API, SSH, and
#                                               NodePort access to. The API load balancer is IPv4 only, so an IPv6
#                                               address would lock you out (default: this machine's public IPv4
#                                               address, looked up over IPv4)
#   KUBECONFIG            path                  A file of its own, never a list or ~/.kube/config, since kops writes
#                                               the cluster's admin credentials into it (default: <work dir>/kubeconfig)
#   AWS_PROFILE           profile               The AWS credentials kops and kubetest2 use (default: unset)
#   AWS_REGION            region                (default: us-east-2)
#   KOPS_VERSION          vX.Y.Z                (default: the pin in .github/workflows/ci-e2e-cloud.yml)
#   KOPS_LINUX_AMD64_SHA256 sha256              What install-tools checks the linux/amd64 kops download against,
#                                               rather than the release's own .sha256 next to it (default: the pin
#                                               in .github/workflows/ci-e2e-cloud.yml)
#   KOPS_COMMIT           sha                   The commit KOPS_VERSION's tag has to point at before install-tools
#                                               builds anything from it (default: the pin in
#                                               .github/workflows/ci-e2e-cloud.yml). Both pins only count when
#                                               KOPS_VERSION is the workflow's, since that's the release they describe
#   KUBERNETES_VERSION    vX.Y.Z                What the cluster runs, no newer than KOPS_VERSION's minor version
#                                               (default: the pin in .github/workflows/ci-e2e-cloud.yml)
#   KOPS_STATE_STORE      s3://bucket           (default: s3://kube-router-kops-state-696277998595, the CI
#                                               account's)
#   KOPS_PERMISSIONS_BOUNDARY arn               The permissions boundary up puts on the IAM roles kops creates, which
#                                               the CI account's role won't create them without. Set it empty to
#                                               skip it, for an account that doesn't have one (default:
#                                               arn:aws:iam::696277998595:policy/kube-router-e2e-boundary, the CI
#                                               account's)
#   E2E_RESULTS_BUCKET    bucket                Where publish and index put the results site (default:
#                                               kube-router-e2e-results-696277998595, the CI account's)
#   E2E_RESULTS_DISTRIBUTION id                 The CloudFront distribution in front of it (default: E1HXXY966V93F1,
#                                               the CI account's, served at https://d17ytqjn3lbc16.cloudfront.net)
#   KUBE_ROUTER_IMAGE     repo:tag | repo@sha256:digest
#                                               What deploy runs. A tag has to be on Docker Hub, and deploy looks it
#                                               up once and uses its digest, while a digest can be from any registry
#                                               and gets used as is (default: cloudnativelabs/kube-router-git:master,
#                                               which kube-router's CI pushes on every merge)
#   KUBE_ROUTER_COMMIT    sha                   The kube-router commit that KUBE_ROUTER_IMAGE was built from, for
#                                               collect's summary.json (default: this checkout's HEAD)
#   E2E_FOCUS             regex                 The specs test runs (default: \[sig-network\])
#   E2E_SKIP              regex                 The specs test skips, replacing hack/e2e-cloud/skips.txt entirely
#                                               (default: the regexes in that file, joined with |, each with a
#                                               comment saying why)
#   E2E_SKIP_EXTRA        regex                 More specs to skip, added to E2E_SKIP with a | (default: none)
#   E2E_PROCS             N                     How many specs test runs at once (default: 25, like kops's own jobs)
#
# KOPS_DISCOVERY_STORE is always empty, whatever you set it to, since pipeline clusters don't have an OIDC discovery
# store, and the kubetest2 kops deployer creates a public bucket for one on every run when the variable is unset.
# KUBECACHEDIR always points into the work dir, so that kubectl's cache stays out of ~/.kube, and so does
# XDG_CACHE_HOME for kubetest2, so that each backend downloads a test package of its own. Go ignores XDG_CACHE_HOME on
# macOS, where both backends share ~/Library/Caches, so only run one backend's test at a time there.
#
# A local run against the CI account uses the pipeline's own role, a RUN_ID of its own, and one kubeconfig per
# backend, and runs each subcommand something like the following:
#
#   export BACKEND=nftables RUN_ID=alice-1
#   AWS_PROFILE=kube-router-ci-integration KUBECONFIG=/tmp/kubeconfig-nftables hack/e2e-cloud.sh install-tools
#   AWS_PROFILE=kube-router-ci-integration KUBECONFIG=/tmp/kubeconfig-nftables hack/e2e-cloud.sh up
#   AWS_PROFILE=kube-router-ci-integration KUBECONFIG=/tmp/kubeconfig-nftables hack/e2e-cloud.sh deploy
#   AWS_PROFILE=kube-router-ci-integration KUBECONFIG=/tmp/kubeconfig-nftables hack/e2e-cloud.sh test
#   hack/e2e-cloud.sh collect
#   AWS_PROFILE=kube-router-ci-integration KUBECONFIG=/tmp/kubeconfig-nftables hack/e2e-cloud.sh down
#
# install-tools needs go, git, and curl, up needs ssh-keygen for the cluster's SSH key, jq, kubectl, and the aws CLI,
# deploy needs curl, jq, and kubectl, test needs jq and kubectl, collect needs jq, publish and index need jq, gzip, and
# the aws CLI, and nothing needs sudo, since every tool we install lands in the work dir.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CI_WORKFLOW="${REPO_ROOT}/.github/workflows/ci-e2e-cloud.yml"

# ci_env_default prints a key from the top-level env block of the CI workflow, which pins the kops and Kubernetes
# versions for the dependency updater, so that local runs use the same ones as CI (like hack/e2e-netpol.sh does)
ci_env_default() {
    awk -v key="$1:" '
        $0 == "env:" { in_env = 1; next }
        in_env && /^[^[:space:]]/ { exit }
        in_env && $1 == key { gsub(/"/, "", $2); print $2; exit }
    ' "${CI_WORKFLOW}"
}

# ---------------------------------------------------------------------------
# Configuration (env with defaults)
# ---------------------------------------------------------------------------
PROVIDER="${PROVIDER:-kops}"
BACKEND="${BACKEND:-iptables}"
RUN_ID_GIVEN="${RUN_ID:-${GITHUB_RUN_ID:-}}"
RUN_ID="${RUN_ID_GIVEN:-local}"
E2E_QUIET="${E2E_QUIET:-${GITHUB_ACTIONS:-false}}"
E2E_ADMIN_ACCESS="${E2E_ADMIN_ACCESS:-}"
KOPS_PINNED_VERSION="$(ci_env_default KOPS_VERSION)"
KOPS_VERSION="${KOPS_VERSION:-${KOPS_PINNED_VERSION}}"
# The pins only describe the workflow's own KOPS_VERSION, so any other one goes unpinned
if [[ "${KOPS_VERSION}" == "${KOPS_PINNED_VERSION}" ]]; then
    KOPS_LINUX_AMD64_SHA256="${KOPS_LINUX_AMD64_SHA256:-$(ci_env_default KOPS_LINUX_AMD64_SHA256)}"
    KOPS_COMMIT="${KOPS_COMMIT:-$(ci_env_default KOPS_COMMIT)}"
else
    KOPS_LINUX_AMD64_SHA256="" KOPS_COMMIT=""
fi
# up checks that it's no newer than kops's own minor version, since the kubetest2 deployer turns off kops's own check
KUBERNETES_VERSION="${KUBERNETES_VERSION:-$(ci_env_default KUBERNETES_VERSION)}"
: "${KOPS_VERSION:?is unset and not declared in ${CI_WORKFLOW}}"
: "${KUBERNETES_VERSION:?is unset and not declared in ${CI_WORKFLOW}}"
CLUSTER_NAME="e2e-${RUN_ID}-${BACKEND}.k8s.local"
export AWS_REGION="${AWS_REGION:-us-east-2}"
# Three zones put the workers in three subnets, so that the suite covers kube-router's overlay and not just direct
# routing
KOPS_ZONES="${AWS_REGION}a,${AWS_REGION}b,${AWS_REGION}c"
# Spot capacity can run out in a zone, so up asks for WORKERS in whichever zones have it, and settles for MIN_WORKERS
# as long as they span at least 2 zones
WORKERS=6
MIN_WORKERS=4
export KOPS_STATE_STORE="${KOPS_STATE_STORE:-s3://kube-router-kops-state-696277998595}"
# No colon, so that setting it empty skips the boundary rather than getting the default
KOPS_PERMISSIONS_BOUNDARY="${KOPS_PERMISSIONS_BOUNDARY-arn:aws:iam::696277998595:policy/kube-router-e2e-boundary}"
E2E_RESULTS_BUCKET="${E2E_RESULTS_BUCKET:-kube-router-e2e-results-696277998595}"
E2E_RESULTS_DISTRIBUTION="${E2E_RESULTS_DISTRIBUTION:-E1HXXY966V93F1}"
# Set but empty, since the kubetest2 kops deployer creates a discovery bucket when the variable is unset, and passes
# any other value to kops create cluster as a discovery store
export KOPS_DISCOVERY_STORE=""
KUBE_ROUTER_IMAGE="${KUBE_ROUTER_IMAGE:-cloudnativelabs/kube-router-git:master}"
KUBE_ROUTER_COMMIT="${KUBE_ROUTER_COMMIT:-}"
NFTABLES_FLAG="--use-nftables-for-netpol=true"
DEFAULT_FOCUS='\[sig-network\]'
E2E_FOCUS="${E2E_FOCUS:-${DEFAULT_FOCUS}}"
E2E_SKIP="${E2E_SKIP:-}"
# Only test reads it, so that the other subcommands don't depend on it
SKIPS_FILE="${REPO_ROOT}/hack/e2e-cloud/skips.txt"
EXPECTED_FAILURES_FILE="${REPO_ROOT}/hack/e2e-cloud/expected-failures.txt"
E2E_SKIP_EXTRA="${E2E_SKIP_EXTRA:-}"
E2E_PROCS="${E2E_PROCS:-25}"

E2E_WORK_DIR="${E2E_WORK_DIR:-${REPO_ROOT}/_output/e2e-cloud/${RUN_ID}-${BACKEND}}"
[[ "${E2E_WORK_DIR}" == /* ]] || E2E_WORK_DIR="${PWD}/${E2E_WORK_DIR}"
KOPS_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in
    x86_64 | amd64) KOPS_ARCH=amd64 ;;
    aarch64 | arm64) KOPS_ARCH=arm64 ;;
    # install-tools refuses it, and nothing else downloads kops
    *) KOPS_ARCH="$(uname -m)" ;;
esac
# A dir per platform and pin set, since install-tools only checks a download when it installs it, and only pins
# linux/amd64's, so that tools checked one way never get reused where they'd be checked another
TOOLS_DIR="${E2E_WORK_DIR}/tools/kops-${KOPS_VERSION}-${KOPS_OS}-${KOPS_ARCH}"
TOOLS_DIR+="${KOPS_COMMIT:+-${KOPS_COMMIT}-${KOPS_LINUX_AMD64_SHA256}}"
LOG_DIR="${E2E_WORK_DIR}/logs"
# We always set KUBECONFIG, so that nothing we run falls back to ~/.kube/config
export KUBECONFIG="${KUBECONFIG:-${E2E_WORK_DIR}/kubeconfig}"
[[ "${KUBECONFIG}" == /* ]] || KUBECONFIG="${PWD}/${KUBECONFIG}"
# kubectl caches API discovery and responses under ~/.kube/cache unless this says otherwise
export KUBECACHEDIR="${E2E_WORK_DIR}/kube-cache"
# What deploy deployed, for collect's summary.json
IMAGE_FILE="${E2E_WORK_DIR}/image.json"
# What test saw, for collect: the worker nodes before and after the suite, the test package, and the exit code
TEST_DIR="${E2E_WORK_DIR}/test"
# What collect writes, which gets published as is, so nothing else may ever go in it
RESULTS_DIR="${E2E_WORK_DIR}/results"
# kubetest2 writes to ./_artifacts and ./_rundir unless these say otherwise
export ARTIFACTS="${E2E_WORK_DIR}/artifacts"
export KUBETEST2_RUN_DIR="${E2E_WORK_DIR}/rundir"
# kubetest2 finds its deployers and testers on PATH, so ours have to come ahead of any others installed there
export PATH="${TOOLS_DIR}:${PATH}"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
log() { echo "=== [e2e-cloud] $* ==="; }

die() {
    echo "$*" >&2
    exit 1
}

validate_config() {
    # The work dir's path and the cluster's DNS name are built from these two
    case "${BACKEND}" in
        iptables | nftables) ;;
        *) die "Unknown BACKEND '${BACKEND}', expected iptables or nftables" ;;
    esac
    if [[ ! "${RUN_ID}" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]]; then
        die "RUN_ID '${RUN_ID}' can only have lowercase letters, digits, and dashes, and no dash at either end"
    fi
    # A CI dispatch can set both, and install-tools builds download URLs and paths from KOPS_VERSION, which a ../ in it
    # could point at someone else's release, so we check them before any phase uses them
    local version
    for version in "${KOPS_VERSION}" "${KUBERNETES_VERSION}"; do
        [[ "${version}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Versions have to look like vX.Y.Z, got '${version}'"
    done
    # kops's tester hands the suite paths under the work dir in an unquoted list of flags
    if [[ "${E2E_WORK_DIR}" == *[[:space:]]* ]]; then
        die "E2E_WORK_DIR can't have whitespace in its path, so point it somewhere without any, got '${E2E_WORK_DIR}'"
    fi
    # With a list, kops could write the cluster's credentials into any of its files, ~/.kube/config included, and
    # kubetest2 splits its --env values on commas, so kops would get a different KUBECONFIG than ours
    if [[ "${KUBECONFIG}" == *[:,]* ]]; then
        die "KUBECONFIG has to be a single file with no comma in its path, got '${KUBECONFIG}'"
    fi
    # kops writes the cluster's admin credentials into KUBECONFIG and down removes them, so it can't be the file
    # everything else on this machine uses, and -ef also catches a link to it
    if [[ "${KUBECONFIG}" == "${HOME}/.kube/config" || "${KUBECONFIG}" -ef "${HOME}/.kube/config" ]]; then
        die "KUBECONFIG can't be your default kubeconfig (~/.kube/config), so give the run a file of its own"
    fi
}

# require_run_id stops up and down from using the "local" default, since two runs that share a name delete each
# other's clusters
require_run_id() {
    if [[ -z "${RUN_ID_GIVEN}" ]]; then
        die "Set RUN_ID to something no one else uses (your name and a number, say), and use the same one for every" \
            "phase of this run"
    fi
}

# is_ipv4 succeeds for a dotted quad, and kops rejects an octet over 255 itself
is_ipv4() {
    [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]
}

# run_phase runs a subcommand's cmd_ function. In quiet mode its output goes to a log under the work dir instead, and
# we only print which phase ran and how it went. Anything but E2E_QUIET=false is quiet, so that a typo fails closed.
run_phase() {
    local phase="$1" fn="cmd_${1//-/_}"
    if [[ "${E2E_QUIET}" == "false" ]]; then
        validate_config
        "${fn}"
        return
    fi
    # The log's path is built from BACKEND and RUN_ID, so we check them before opening it, and only say what's wrong
    # outside quiet mode, since this output may be public
    if ! (validate_config) > /dev/null 2>&1; then
        log "${phase} FAILED, since a setting isn't valid (E2E_QUIET=false says which)"
        return 1
    fi
    local logfile="${LOG_DIR}/${phase}.log" start=${SECONDS} rc
    log "${phase} for ${CLUSTER_NAME}, logging to ${logfile#"${REPO_ROOT}/"}"
    mkdir -p "${LOG_DIR}"
    # Bash ignores errexit inside anything run as a condition, so we run the phase in a subshell of its own rather
    # than under "|| rc=$?"
    set +e
    (
        set -e
        "${fn}"
    ) > "${logfile}" 2>&1
    rc=$?
    set -e
    local took="$(((SECONDS - start) / 60))m$(((SECONDS - start) % 60))s"
    if ((rc == 0)); then
        log "${phase} succeeded in ${took}"
    else
        log "${phase} FAILED (exit ${rc}) after ${took}"
    fi
    return "${rc}"
}

# provider runs PROVIDER's provider_<name>_<phase> function with the rest of the arguments. Only what depends on how
# the cluster gets built goes through here, such as how test launches the suite, since the rest only needs a
# kubeconfig and is shared.
provider() {
    local fn="provider_${PROVIDER}_$1"
    if ! declare -F "${fn}" > /dev/null; then
        die "PROVIDER '${PROVIDER}' doesn't implement $1"
    fi
    "${fn}" "${@:2}"
}

# kctl runs kubectl against our cluster's context, which kops names after the cluster, so that a KUBECONFIG for the
# other backend's cluster fails rather than getting deployed to, and with a timeout, since kubectl has none by default
kctl() {
    kubectl --context="${CLUSTER_NAME}" --request-timeout=1m "$@"
}

# resolve_image sets DEPLOY_IMAGE to KUBE_ROUTER_IMAGE by digest, so that every node runs the same image even if the
# tag moves. We look tags up with a HEAD request, which Docker Hub doesn't count against its pull rate limit, so that
# we don't need crane or a Docker daemon.
resolve_image() {
    local image="${KUBE_ROUTER_IMAGE}"
    if [[ "${image}" =~ ^[a-z0-9._:/-]+@sha256:[0-9a-f]{64}$ ]]; then
        DEPLOY_IMAGE="${image}"
        return
    fi
    # Docker Hub namespaces have no dots, so this also turns away other registries' hosts
    if [[ ! "${image}" =~ ^(docker\.io/)?([a-z0-9_-]+/[a-z0-9._/-]+):([A-Za-z0-9_.-]+)$ ]]; then
        die "KUBE_ROUTER_IMAGE has to be a Docker Hub <repo>:<tag>, or <repo>@sha256:<digest> from any registry," \
            "got '${image}'"
    fi
    local repo="${BASH_REMATCH[2]}" tag="${BASH_REMATCH[3]}" token digest
    token="$(curl -fsS --retry 3 \
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:${repo}:pull" | jq -r .token)" ||
        die "Couldn't get a Docker Hub token for ${repo}, see the error above"
    # We accept an image index first, so that a multi-arch tag gives us the digest every architecture shares
    local accept="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"
    accept+=", application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
    digest="$(curl -fsSI --retry 3 -H "Authorization: Bearer ${token}" -H "Accept: ${accept}" \
        "https://registry-1.docker.io/v2/${repo}/manifests/${tag}" |
        awk 'tolower($1) == "docker-content-digest:" { print $2 }' | tr -d '\r')" ||
        die "Couldn't look up ${repo}:${tag} on Docker Hub, see the error above"
    if [[ ! "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        die "Docker Hub didn't return a sha256 digest for ${repo}:${tag}, got '${digest}'"
    fi
    DEPLOY_IMAGE="docker.io/${repo}@${digest}"
    log "${image} is ${DEPLOY_IMAGE}"
}

# wait_for_kube_router waits for kube-router's rollout, then checks every pod's image and args itself, so that the
# suite only ever runs against DEPLOY_IMAGE on BACKEND
wait_for_kube_router() {
    local wait=10m
    # kctl's 1m request timeout would cut off a healthy watch, so this one outlasts --timeout while still bounding a
    # stalled request
    if ! kctl -n kube-system rollout status daemonset/kube-router --timeout="${wait}" --request-timeout=11m; then
        kctl -n kube-system get pods -l k8s-app=kube-router -o wide || true
        die "kube-router didn't finish rolling out on ${CLUSTER_NAME} within ${wait}, see the pods above"
    fi
    local desired pods pod gone ready image args problem checked=0 bad=0
    desired="$(kctl -n kube-system get daemonset kube-router -o jsonpath='{.status.desiredNumberScheduled}')"
    # We check the pod's spec rather than its imageID, since containerd can report a different cached digest for the
    # same image, such as an index we never asked for
    local template='{range .items[*]}{.metadata.name}|{.metadata.deletionTimestamp}'
    template+='|{.status.conditions[?(@.type=="Ready")].status}'
    template+='|{.spec.containers[?(@.name=="kube-router")].image}'
    template+='|{.spec.containers[?(@.name=="kube-router")].args}{"\n"}{end}'
    pods="$(kctl -n kube-system get pods -l k8s-app=kube-router -o jsonpath="${template}")"
    while IFS='|' read -r pod gone ready image args; do
        # A pod from before the rollout can take a moment to go away
        [[ -n "${pod}" && -z "${gone}" ]] || continue
        ((++checked))
        problem=""
        if [[ "${ready}" != True ]]; then
            problem="isn't Ready"
        elif [[ "${image}" != "${DEPLOY_IMAGE}" ]]; then
            problem="runs '${image}'"
        elif [[ "${BACKEND}" == nftables && "${args}" != *"\"${NFTABLES_FLAG}\""* ]]; then
            problem="runs kube-router without ${NFTABLES_FLAG}"
        elif [[ "${BACKEND}" == iptables && "${args}" == *"\"${NFTABLES_FLAG}\""* ]]; then
            problem="runs kube-router with ${NFTABLES_FLAG}"
        fi
        if [[ -n "${problem}" ]]; then
            echo "${pod} ${problem}" >&2
            ((++bad))
        fi
    done <<< "${pods}"
    if ((bad > 0 || checked != desired)); then
        kctl -n kube-system get pods -l k8s-app=kube-router -o wide || true
        die "Expected ${desired} kube-router pods that are Ready and run ${DEPLOY_IMAGE} for ${BACKEND}, but" \
            "${bad} of the ${checked} we found aren't, see above"
    fi
    log "All ${checked} kube-router pods on ${CLUSTER_NAME} are Ready and run ${DEPLOY_IMAGE}, for ${BACKEND}"
}

# record_workers writes the cluster's worker nodes to <work dir>/test/workers-<when>.json. A replaced node gets a new
# UID and providerID even if it reuses a name, and a reclaimed one can stay listed as NotReady for a while.
record_workers() {
    local when="$1" workers
    workers="$(kctl get nodes -l '!node-role.kubernetes.io/control-plane' -o json | jq '[.items[] | {
        name: .metadata.name,
        uid: .metadata.uid,
        providerID: .spec.providerID,
        created: .metadata.creationTimestamp,
        ready: ([.status.conditions[]? | select(.type == "Ready") | .status][0] // "Unknown")
    }] | sort_by(.name)')" || return 1
    echo "${workers}" > "${TEST_DIR}/workers-${when}.json"
    log "${CLUSTER_NAME} has $(jq length <<< "${workers}") worker nodes ${when} the suite"
}

# wait_for_workers waits until WORKERS workers are Ready, each with a zone, or SECONDS reaches $1, then fails unless at
# least MIN_WORKERS are, across at least 2 zones. A worker can be Ready before the cloud controller labels its zone, so
# those don't count as a zone, and a failed kubectl just counts as none Ready yet.
wait_for_workers() {
    local deadline="$1" ready=0 unlabeled=0 count=0 zones=""
    while :; do
        read -r ready unlabeled count zones <<< "$(kctl get nodes -l '!node-role.kubernetes.io/control-plane' -o json |
            jq -r '[.items[] | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))
                | .metadata.labels["topology.kubernetes.io/zone"]] | (map(values) | unique) as $zones
            | "\(length) \(map(nulls) | length) \($zones | length) \($zones | join(","))"' || echo 0 0 0)"
        (((ready < WORKERS || unlabeled > 0) && SECONDS < deadline)) || break
        sleep 15
    done
    log "${CLUSTER_NAME} has ${ready} of ${WORKERS} workers Ready, across ${zones:-no zones}"
    if ((ready < MIN_WORKERS || count < 2)); then
        die "${CLUSTER_NAME} needs at least ${MIN_WORKERS} Ready workers across at least 2 zones, most likely for" \
            "lack of spot capacity"
    fi
}

# ---------------------------------------------------------------------------
# kops provider
# ---------------------------------------------------------------------------

# kops_install_binary downloads the kops release into TOOLS_DIR if it isn't there yet, checking it against
# KOPS_LINUX_AMD64_SHA256 on linux/amd64, and against the release's own checksum anywhere else
kops_install_binary() {
    local kops="${TOOLS_DIR}/kops"
    if [[ ! -x "${kops}" ]]; then
        [[ "${KOPS_ARCH}" == amd64 || "${KOPS_ARCH}" == arm64 ]] || die "No kops release for architecture ${KOPS_ARCH}"
        local url="https://github.com/kubernetes/kops/releases/download/${KOPS_VERSION}/kops-${KOPS_OS}-${KOPS_ARCH}"
        log "Installing kops ${KOPS_VERSION} into ${TOOLS_DIR#"${REPO_ROOT}/"}"
        mkdir -p "${TOOLS_DIR}"
        # -f so that a bad version fails here, rather than saving the 404 page as the binary
        curl -fsSL --retry 3 -o "${kops}.download" "${url}"
        local want got want_from=KOPS_LINUX_AMD64_SHA256
        if [[ "${KOPS_OS}/${KOPS_ARCH}" == linux/amd64 && -n "${KOPS_LINUX_AMD64_SHA256}" ]]; then
            want="${KOPS_LINUX_AMD64_SHA256}"
        else
            # This one comes from the same place as the download, so it only catches a corrupt one
            want_from="${url}.sha256"
            # An unpinned version has already said so
            if [[ -n "${KOPS_LINUX_AMD64_SHA256}" ]]; then
                log "Only the linux/amd64 kops download is pinned, so we check ${KOPS_OS}/${KOPS_ARCH}'s against" \
                    "${want_from}"
            fi
            want="$(curl -fsSL --retry 3 "${want_from}" | awk '{print $1}')"
        fi
        # Some macOS releases ship shasum but not sha256sum
        if command -v sha256sum > /dev/null 2>&1; then
            got="$(sha256sum "${kops}.download" | awk '{print $1}')"
        else
            got="$(shasum -a 256 "${kops}.download" | awk '{print $1}')"
        fi
        if [[ "${want}" != "${got}" ]]; then
            die "Checksum mismatch for ${url}: ${want_from} has '${want}', but the download's is '${got}'"
        fi
        chmod +x "${kops}.download"
        mv "${kops}.download" "${kops}"
    fi
    local version
    version="$("${kops}" version --short)" || die "${kops} version --short failed"
    if [[ "${version}" != "${KOPS_VERSION#v}" ]]; then
        die "${kops} reports '${version}', expected ${KOPS_VERSION#v}"
    fi
}

# kops_build_kubetest2 builds kubetest2, the kops deployer, and the kops tester into TOOLS_DIR if they aren't there yet.
# kops's tests/e2e module replaces k8s.io/kops with the checkout around it, so they can't be go installed at a
# version, and we build them from a checkout at KOPS_VERSION the way its tests/e2e/e2e.mk does. kubetest2 gets built in
# the same module, so that it's the version kops pins.
kops_build_kubetest2() {
    local tools=(kubetest2 kubetest2-kops kubetest2-tester-kops) tool missing=()
    for tool in "${tools[@]}"; do
        [[ -x "${TOOLS_DIR}/${tool}" ]] || missing+=("${tool}")
    done
    # We rebuild all three when any is missing, so that they always come from the same checkout
    if [[ ${#missing[@]} -eq 0 ]]; then
        return
    fi
    local src="${TOOLS_DIR}/.kops-src"
    log "Building ${tools[*]} from kops ${KOPS_VERSION} into ${TOOLS_DIR#"${REPO_ROOT}/"}"
    # The subshell's trap removes the checkout even when the build fails, so that kube-router's gofmt target, which
    # finds every .go file under the repo, never picks it up
    (
        trap 'rm -rf "${src}"' EXIT
        rm -rf "${src}"
        mkdir -p "${TOOLS_DIR}"
        # We fetch just the tag rather than clone --branch, which warns that an annotated tag isn't a commit
        git init -q "${src}"
        git -C "${src}" fetch -q --depth 1 https://github.com/kubernetes/kops.git "refs/tags/${KOPS_VERSION}"
        # kops's tags are annotated, so we compare the commit the tag points at rather than the tag object
        local commit
        commit="$(git -C "${src}" rev-parse 'FETCH_HEAD^{commit}')"
        if [[ -n "${KOPS_COMMIT}" && "${commit}" != "${KOPS_COMMIT}" ]]; then
            die "kops's ${KOPS_VERSION} tag points at ${commit}, but KOPS_COMMIT pins ${KOPS_COMMIT}"
        fi
        git -C "${src}" checkout -q FETCH_HEAD
        # GOWORK=off, since a go.work in kube-router's checkout would otherwise claim the kops checkout inside it.
        # We share the user's GOCACHE and GOMODCACHE, which are safe to use concurrently and which CI's setup-go
        # caches, but keep Go's and the C compiler's scratch files in the checkout, so that they go away with it.
        mkdir -p "${src}/_tmp"
        GOWORK=off GOTMPDIR="${src}/_tmp" TMPDIR="${src}/_tmp" go -C "${src}/tests/e2e" build -o "${src}/_bin/" \
            ./kubetest2-kops ./kubetest2-tester-kops sigs.k8s.io/kubetest2
        # go build may copy a binary into place rather than rename it, so we only move them into TOOLS_DIR once all
        # three are built, and an interrupted build can't leave a partial one behind that looks installed
        for tool in "${tools[@]}"; do
            mv "${src}/_bin/${tool}" "${TOOLS_DIR}/${tool}"
        done
    )
}

provider_kops_install_tools() {
    if [[ "${KOPS_VERSION}" != "${KOPS_PINNED_VERSION}" ]]; then
        log "kops ${KOPS_VERSION} isn't the pinned ${KOPS_PINNED_VERSION}, so this run isn't pinned: we check its" \
            "download against the release's own .sha256, and not which commit its tag points at"
    fi
    kops_install_binary
    kops_build_kubetest2
    log "Using kops ${KOPS_VERSION}, and kubetest2 with its kops deployer and tester built from the same tag, in" \
        "${TOOLS_DIR#"${REPO_ROOT}/"}"
}

# kops_have_tools succeeds when install-tools has put every tool named in TOOLS_DIR. We never settle for one further
# along PATH, since kubetest2 could find some other version of its deployer there.
kops_have_tools() {
    local tool
    for tool in "$@"; do
        [[ -x "${TOOLS_DIR}/${tool}" ]] || return 1
    done
}

kops_require_tools() {
    local tool
    for tool in "$@"; do
        kops_have_tools "${tool}" || die "${tool} isn't in ${TOOLS_DIR}, run install-tools first"
    done
}

# kops_check_up_config checks what only up uses, so that a bad value can't stop down from cleaning up
kops_check_up_config() {
    if [[ -n "${E2E_ADMIN_ACCESS}" ]] && ! is_ipv4 "${E2E_ADMIN_ACCESS%/32}"; then
        die "E2E_ADMIN_ACCESS has to be one IPv4 address, with or without /32, got '${E2E_ADMIN_ACCESS}'"
    fi
    if [[ ! "${KUBERNETES_VERSION}" =~ ^v([0-9]+)\.([0-9]+)\.[0-9]+$ ]]; then
        die "KUBERNETES_VERSION has to look like vX.Y.Z, got '${KUBERNETES_VERSION}'"
    fi
    local k8s_major="${BASH_REMATCH[1]}" k8s_minor="${BASH_REMATCH[2]}"
    if [[ ! "${KOPS_VERSION}" =~ ^v([0-9]+)\.([0-9]+)\. ]]; then
        die "KOPS_VERSION has to look like vX.Y.Z, got '${KOPS_VERSION}'"
    fi
    # The deployer turns off kops's own check for a Kubernetes release newer than kops, so we make it here
    if ((k8s_major != BASH_REMATCH[1] || k8s_minor > BASH_REMATCH[2])); then
        die "kops ${KOPS_VERSION} supports Kubernetes up to v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}, got" \
            "${KUBERNETES_VERSION}"
    fi
}

# kops_kubetest2 runs kubetest2's kops deployer with the flags that up, test, and down all have to agree on. The
# deployer replaces kops's environment, so KUBECONFIG has to go through --env, or kops would write the cluster's admin
# credentials into ~/.kube/config. TMPDIR is where it keeps the cluster's SSH key.
kops_kubetest2() {
    local create_args=(
        --networking=kube-router
        --topology=public
        --dns=none
        --zones="${KOPS_ZONES}"
        # With AWSSingleNodesInstanceGroup (below), kops makes one worker group across every zone's second subnet,
        # which these extra blocks give it, so that Auto Scaling can put a worker wherever there's spot capacity
        --network-cidr="172.20.0.0/16,172.21.0.0/16,172.22.0.0/16,172.23.0.0/16"
        --control-plane-size=m7i.4xlarge
        # 4 vCPU each, so that both backends still fit in the CI account's 64 vCPU spot quota. The c types give a zone
        # more spot capacity to draw on, and their 8 GiB is plenty, since a worker peaks at about 1 GiB in use.
        --node-count="${WORKERS}"
        --node-size="m7i.xlarge,m6i.xlarge,m5.xlarge,c7i.xlarge,c6i.xlarge,c5.xlarge"
        # One IP for the API's load balancer, in the control plane's zone. With one per zone, a NAT in front of us (like
        # the GitHub runners') can use the same source port for two of them, and since they all forward to the one
        # control plane node with our address preserved, it takes both for one connection and resets the older.
        --set="spec.api.loadBalancer.subnets[0].name=${KOPS_ZONES%%,*}"
    )
    if [[ -n "${KOPS_PERMISSIONS_BOUNDARY}" ]]; then
        create_args+=(--set="spec.iam.permissionsBoundary=${KOPS_PERMISSIONS_BOUNDARY}")
    fi
    # Only up sets node_port_access. The deployer always adds nodePortAccess=0.0.0.0/0 ahead of our create args, and
    # kops's --set replaces the list entry at an index rather than adding one, so that's the only entry left.
    if [[ -n "${node_port_access:-}" ]]; then
        create_args+=(--set="spec.nodePortAccess[0]=${node_port_access}")
    fi
    # kops create cluster has no flags for these, so the deployer sets them on the worker group with kops edit
    # instancegroup --set, before anything gets created: spot only, a minSize that kops's validation settles for (up
    # asks for the rest afterwards), and no AZ rebalancing, which would swap workers out in the middle of the suite
    local workers=(
        spec.mixedInstancesPolicy.onDemandBase=0
        spec.mixedInstancesPolicy.onDemandAboveBase=0
        spec.mixedInstancesPolicy.spotAllocationStrategy=capacity-optimized
        "spec.minSize=${MIN_WORKERS}"
        spec.suspendProcesses=AZRebalance
    )
    TMPDIR="${E2E_WORK_DIR}/tmp" kubetest2 kops -v=2 \
        --cloud-provider=aws \
        --cluster-name="${CLUSTER_NAME}" \
        --kops-binary-path="${TOOLS_DIR}/kops" \
        --create-args="${create_args[*]}" \
        "${workers[@]/#/--node-instance-group-overrides=}" \
        --env="KUBECONFIG=${KUBECONFIG}" \
        --env=KOPS_FEATURE_FLAGS=AWSSingleNodesInstanceGroup \
        "$@"
}

# kops_cluster_gone only succeeds when the state store says the cluster isn't there, so that a failed read (a denied
# call, say) counts as a cluster that may still exist
kops_cluster_gone() {
    local out
    if out="$(kops get cluster --name "${CLUSTER_NAME}" 2>&1)"; then
        return 1
    fi
    if [[ "${out}" == *"cluster not found \"${CLUSTER_NAME}\""* ]]; then
        return 0
    fi
    echo "${out}" >&2
    return 1
}

# kops_admin_access prints E2E_ADMIN_ACCESS, or this machine's public IPv4 address, as a /32. We don't leave it to the
# deployer, whose lookup can return an IPv6 address that the cluster's IPv4-only API load balancer never sees.
kops_admin_access() {
    if [[ -n "${E2E_ADMIN_ACCESS}" ]]; then
        echo "${E2E_ADMIN_ACCESS%/32}/32"
        return
    fi
    local url ip
    for url in https://checkip.amazonaws.com https://ifconfig.co; do
        ip="$(curl -4 -fsS --max-time 10 "${url}" 2> /dev/null | tr -d '[:space:]')" || continue
        if is_ipv4 "${ip}"; then
            echo "${ip}/32"
            return
        fi
    done
    return 1
}

provider_kops_up() {
    kops_require_tools kops kubetest2 kubetest2-kops
    kops_check_up_config
    local admin_access
    if ! admin_access="$(kops_admin_access)"; then
        die "Couldn't look up this machine's public IPv4 address, so set E2E_ADMIN_ACCESS to the IPv4 address that" \
            "should reach the cluster's API and SSH"
    fi
    # The deployer deletes any cluster with our name before creating its own, so we check as late as we can. Two runs
    # that share a RUN_ID can still both get past this, which is why each run needs its own.
    if ! kops_cluster_gone; then
        die "${CLUSTER_NAME} is already in ${KOPS_STATE_STORE} (or we couldn't check). If it's left over from this" \
            "run, run down first, and otherwise use another RUN_ID"
    fi
    local wait=20m
    # In quiet mode this only goes to the log, so the address stays out of public job logs
    log "Creating ${CLUSTER_NAME} with Kubernetes ${KUBERNETES_VERSION} in ${KOPS_ZONES}, with API, SSH, and" \
        "NodePort access limited to ${admin_access}"
    # The deployer passes this to kops create cluster as --admin-access, which kops also uses for SSH, since we don't
    # set --ssh-access
    if ! node_port_access="${admin_access}" kops_kubetest2 --up --kubernetes-version="${KUBERNETES_VERSION}" \
        --validation-wait="${wait}" --admin-access="${admin_access}"; then
        die "kubetest2 kops --up failed for ${CLUSTER_NAME} (a cluster that doesn't validate within ${wait} counts)," \
            "see its output above"
    fi
    # The deployer only logs it when kops validate cluster exits 2 (it found failures but didn't hit an error), and
    # still exits 0, so we check once more ourselves
    if ! kops validate cluster --name "${CLUSTER_NAME}"; then
        die "kops validate cluster failed for ${CLUSTER_NAME} after up, see its output above"
    fi
    # kops never sets the group's desired capacity, so it started at minSize, which is all kops's validation waits for
    if ! aws autoscaling set-desired-capacity --auto-scaling-group-name "nodes.${CLUSTER_NAME}" \
        --desired-capacity "${WORKERS}"; then
        die "Couldn't ask nodes.${CLUSTER_NAME} for ${WORKERS} workers, see the aws CLI's error above"
    fi
    # A spot worker takes about 2 minutes from launch to joining, so this leaves room for launches that fail in a dry
    # zone to be retried in another
    wait_for_workers $((SECONDS + 10 * 60))
    log "${CLUSTER_NAME} is up and validated"
}

provider_kops_down() {
    # kops alone is enough to check for the cluster and delete it, so a broken install still gets cleaned up
    kops_require_tools kops
    # The deployer's down succeeds without deleting anything when it can't read the cluster, so we always check
    if ! kops_have_tools kubetest2 kubetest2-kops; then
        log "kubetest2 or its kops deployer isn't in ${TOOLS_DIR}, so we're checking the state store with kops alone"
    elif ! kops_kubetest2 --down; then
        log "kubetest2 kops --down failed for ${CLUSTER_NAME}, so we're checking the state store ourselves"
    fi
    if kops_cluster_gone; then
        log "${CLUSTER_NAME} is gone"
        return
    fi
    log "${CLUSTER_NAME} may still exist, so we're deleting it with kops delete cluster"
    # We only trust what the state store says afterwards, not kops delete's exit status
    kops delete cluster --name "${CLUSTER_NAME}" --yes --wait=20m || true
    if ! kops_cluster_gone; then
        die "${CLUSTER_NAME} may still exist in ${KOPS_STATE_STORE}, see the output above, and delete it with" \
            "kops delete cluster --name ${CLUSTER_NAME} --yes once that's fixed"
    fi
    log "${CLUSTER_NAME} is gone"
}

# provider_kops_deploy points the DaemonSet from kops's networking.kuberouter addon at DEPLOY_IMAGE, its install-cni
# init container included so that nodes only pull the one image, and adds the nftables flag unless it's already there.
# The test ops fail the patch if a kops bump moves those containers. The patch leaves the addon version kops-channels
# recorded on kube-system alone, so it skips the addon on its next pass rather than re-applying it over the patch
# (channels/pkg/channels/addon.go in kops).
provider_kops_deploy() {
    local args flag=""
    args="$(kctl -n kube-system get daemonset kube-router -o jsonpath='{.spec.template.spec.containers[0].args}')" ||
        die "Couldn't read the kube-router DaemonSet on ${CLUSTER_NAME}, see kubectl's error above"
    if [[ "${BACKEND}" == nftables && "${args}" != *"\"${NFTABLES_FLAG}\""* ]]; then
        flag="${NFTABLES_FLAG}"
    fi
    local patch
    patch="$(jq -nc --arg image "${DEPLOY_IMAGE}" --arg flag "${flag}" '"/spec/template/spec" as $t | [
        {op: "test", path: "\($t)/containers/0/name", value: "kube-router"},
        {op: "test", path: "\($t)/initContainers/0/name", value: "install-cni"},
        {op: "replace", path: "\($t)/containers/0/image", value: $image},
        {op: "replace", path: "\($t)/initContainers/0/image", value: $image}
    ] + if $flag == "" then [] else [{op: "add", path: "\($t)/containers/0/args/-", value: $flag}] end')"
    if ! kctl -n kube-system patch daemonset kube-router --type=json -p "${patch}"; then
        die "Couldn't patch the kube-router DaemonSet on ${CLUSTER_NAME}, see kubectl's error above"
    fi
}

# provider_kops_test runs the suite through kops's tester, which reads the cluster's spec from the state store to add
# the e2e flags for its cloud (provider, zones, and the like) to the ginkgo tester flags it gets. The ginkgo tester
# caches the test package in os.UserCacheDir(), so we give each backend its own.
provider_kops_test() {
    kops_require_tools kops kubetest2 kubetest2-kops kubetest2-tester-kops
    # kops's tester writes to kops_kubetest2's TMPDIR, which up only creates when it generates an SSH key
    mkdir -p "${E2E_WORK_DIR}/tmp" || die "Couldn't create the temp dir kops's tester needs, see mkdir's error above"
    XDG_CACHE_HOME="${E2E_WORK_DIR}/cache" kops_kubetest2 --test=kops -- "$@"
}

# ---------------------------------------------------------------------------
# Subcommand implementations
# ---------------------------------------------------------------------------
cmd_install_tools() {
    provider install_tools
}

# forget_from removes what $1 and the phases after it recorded for collect, so that a new attempt at a phase is never
# paired with a later phase's results from an earlier attempt
forget_from() {
    local files=("${ARTIFACTS}/junit_01.xml"
        "${TEST_DIR}"/{workers-before.json,workers-after.json,package-version,exit-code,narrowed.json})
    [[ "$1" == test ]] || files+=("${E2E_WORK_DIR}/deploy.exit-code" "${IMAGE_FILE}")
    [[ "$1" != up ]] || files+=("${E2E_WORK_DIR}/up.ok")
    rm -f "${files[@]}"
}

# up leaves up.ok in the work dir when it succeeds, so that collect can tell when it didn't
cmd_up() {
    require_run_id
    forget_from up
    provider up
    touch "${E2E_WORK_DIR}/up.ok"
}

cmd_deploy() {
    require_run_id
    forget_from deploy
    # We don't record the 128 and up that a signal gives, so that collect takes a deploy that got cut off for one that
    # never ran rather than one that failed. kubectl exits 1 on SIGINT, which is why the traps give the subshell the
    # signal's status. Bash ignores errexit in anything run as a condition, hence the subshell.
    local rc
    set +e
    (
        set -e
        trap 'exit 130' INT
        trap 'exit 143' TERM
        resolve_image
        log "Deploying ${DEPLOY_IMAGE} to ${CLUSTER_NAME}"
        provider deploy
        # We record it as soon as the cluster has it, so that a deploy that fails later still says what it tried
        jq -n --arg requested "${KUBE_ROUTER_IMAGE}" --arg image "${DEPLOY_IMAGE}" \
            '{requested: $requested, image: $image, digest: ($image | sub("^.*@"; ""))}' > "${IMAGE_FILE}"
        wait_for_kube_router
    )
    rc=$?
    set -e
    ((rc >= 128)) || echo "${rc}" > "${E2E_WORK_DIR}/deploy.exit-code"
    return "${rc}"
}

cmd_test() {
    require_run_id
    # A previous attempt's results would pass for this one's, so they go before anything here can fail
    local report="${ARTIFACTS}/junit_01.xml"
    forget_from test
    # E2E_SKIP replaces the file rather than adding to it, while E2E_SKIP_EXTRA adds to whichever one we use
    local skip="${E2E_SKIP}" line
    if [[ -z "${skip}" ]]; then
        [[ -r "${SKIPS_FILE}" ]] || die "Couldn't read ${SKIPS_FILE#"${REPO_ROOT}/"}, which has the default skips"
        while IFS= read -r line || [[ -n "${line}" ]]; do
            [[ "${line}" != *[^[:space:]]* || "${line}" == \#* ]] || skip+="${skip:+|}${line}"
        done < "${SKIPS_FILE}"
        [[ -n "${skip}" ]] || die "${SKIPS_FILE#"${REPO_ROOT}/"} has no skips in it, only comments and blank lines"
    fi
    skip+="${E2E_SKIP_EXTRA:+|${E2E_SKIP_EXTRA}}"
    # The suite uses KUBECONFIG's current context rather than kctl's --context, so it has to be our cluster
    local context
    context="$(kctl config current-context 2> /dev/null || true)"
    if [[ "${context}" != "${CLUSTER_NAME}" ]]; then
        die "The suite runs against KUBECONFIG's current context, which has to be ${CLUSTER_NAME} but is" \
            "'${context}', so use the KUBECONFIG that up wrote for this backend"
    fi
    # The ginkgo tester downloads the latest release's test package unless told otherwise, so we ask the cluster
    local version
    version="$(kctl version -o json | jq -r .serverVersion.gitVersion)" ||
        die "Couldn't read the Kubernetes version ${CLUSTER_NAME} runs, see kubectl's error above"
    mkdir -p "${TEST_DIR}"
    echo "${version}" > "${TEST_DIR}/package-version"
    # What narrowed the suite, each null when it's the default, since collect may not run with the same environment
    jq -n --arg focus "${E2E_FOCUS}" --arg default "${DEFAULT_FOCUS}" --arg skip "${E2E_SKIP}" \
        --arg extra "${E2E_SKIP_EXTRA}" 'def text: if . == "" then null else . end;
        {focus: (if $focus == $default then null else $focus end), skip: ($skip | text), skip_extra: ($extra | text)}' \
        > "${TEST_DIR}/narrowed.json"
    record_workers before || die "Couldn't list the worker nodes on ${CLUSTER_NAME}, see kubectl's error above"
    local rc=0
    log "Running the specs matching '${E2E_FOCUS}' from the ${version} test package, ${E2E_PROCS} at a time," \
        "skipping '${skip}'"
    # Like kops's own jobs, we give the suite an hour and don't retry flaky specs, and ginkgo still writes the JUnit
    # when it times out
    provider test --test-package-version="${version}" --parallel="${E2E_PROCS}" --timeout=60m \
        --focus-regex="${E2E_FOCUS}" --skip-regex="${skip}" || rc=$?
    echo "${rc}" > "${TEST_DIR}/exit-code"
    record_workers after ||
        log "Couldn't list the worker nodes on ${CLUSTER_NAME} after the suite, see kubectl's error above"
    if [[ ! -s "${report}" ]]; then
        die "The suite didn't write ${report#"${REPO_ROOT}/"} (kubetest2 exited ${rc}), so it didn't run to the" \
            "end, see its output above"
    fi
    if ((rc == 0)); then
        log "Every spec passed, see ${report#"${REPO_ROOT}/"}"
    else
        log "The suite finished with failures (kubetest2 exited ${rc}), see ginkgo's summary above and" \
            "${report#"${REPO_ROOT}/"}, and collect decides what they mean"
    fi
}

# cmd_collect writes RESULTS_DIR from what the earlier phases left in the work dir, without the cluster or AWS. The
# fields of summary.json are the object at the end of the jq below: finished is when collect ran, suite_seconds is how
# long the suite took, and the counts and spec lists cover distinct [It] specs, where a spec with any failed report
# counts as failed. narrowed says test ran with its own E2E_FOCUS, E2E_SKIP (in place of skips.txt), or E2E_SKIP_EXTRA,
# kept in focus, skip, and skip_extra (null when it's the default), so that a narrowed pass isn't taken for a full one.
cmd_collect() {
    require_run_id
    local report="${ARTIFACTS}/junit_01.xml" junit=false up=false commit="${KUBE_ROUTER_COMMIT}" summary
    rm -rf "${RESULTS_DIR}"
    mkdir -p "${RESULTS_DIR}/junit"
    if [[ -s "${report}" ]]; then
        # A private ECR registry's host names its AWS account, so the public copy and summary.json leave that out
        sed -E 's/[0-9]{12}(\.dkr\.ecr\.)/ACCOUNT\1/g' "${report}" > "${RESULTS_DIR}/junit/junit_01.xml"
        junit=true
    fi
    [[ ! -e "${E2E_WORK_DIR}/up.ok" ]] || up=true
    [[ -n "${commit}" ]] || commit="$(git -C "${REPO_ROOT}" rev-parse HEAD 2> /dev/null || true)"
    # The testcase and suite lines are all we read, so that jq never parses the megabytes of skipped specs' XML. Names
    # are XML-escaped there, so we decode them, and the list's entries too in case one got copied with the escapes.
    summary="$({ grep -sE '</?testsuites[ >]|<testcase |"SpecialSuiteFailureReason"' "${report}" || true; } |
        jq -Rn --arg run_id "${RUN_ID}" --arg backend "${BACKEND}" --arg cluster "${CLUSTER_NAME}" \
            --arg commit "${commit}" --arg kops "${KOPS_VERSION}" --arg kubernetes "${KUBERNETES_VERSION}" \
            --arg package "$(cat "${TEST_DIR}/package-version" 2> /dev/null || true)" \
            --arg deploy_rc "$(cat "${E2E_WORK_DIR}/deploy.exit-code" 2> /dev/null || true)" \
            --arg test_rc "$(cat "${TEST_DIR}/exit-code" 2> /dev/null || true)" \
            --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
            --argjson up "${up}" --argjson junit "${junit}" \
            --argjson image "$(cat "${IMAGE_FILE}" 2> /dev/null || echo null)" \
            --argjson before "$(cat "${TEST_DIR}/workers-before.json" 2> /dev/null || echo null)" \
            --argjson after "$(cat "${TEST_DIR}/workers-after.json" 2> /dev/null || echo null)" \
            --argjson narrowing "$(cat "${TEST_DIR}/narrowed.json" 2> /dev/null || echo null)" \
            --rawfile list "${EXPECTED_FAILURES_FILE}" '
        def unxml: gsub("&#34;"; "\"") | gsub("&#39;"; "'\''") | gsub("&lt;"; "<") | gsub("&gt;"; ">")
            | gsub("&amp;"; "&");
        def failed: IN("failed", "panicked", "timedout", "interrupted", "aborted");
        def text: if . == "" then null else . end;
        def setup: test("^\\[(BeforeSuite|SynchronizedBeforeSuite|ReportBeforeSuite)\\]");
        [inputs] as $lines
        | [$lines[] | capture("<testcase name=\"(?<name>[^\"]*)\" classname=\"[^\"]*\" status=\"(?<status>[a-z]+)\"";
            "g")] as $cases
        # Every testcase but the [It] ones is a suite node, and each parallel process can report its own copy
        | [$cases[] | select((.name | startswith("[It] ") | not) and (.status | failed)) | .name | unxml]
            as $suite_failures
        | ([$suite_failures[] | select(setup | not)] | unique) as $teardown
        | [$lines[] | capture("<testsuites [^>]*time=\"(?<t>[0-9.]+)\"").t | tonumber | round][0] as $seconds
        | [$lines[] | capture("\"SpecialSuiteFailureReason\" value=\"(?<r>[^\"]+)\"").r | unxml][0] as $cut_short
        | [$cases | map(select(.name | startswith("[It] "))) | group_by(.name)[] | {name: (.[0].name | unxml),
            result: (if any(.status | failed) then "failed" elif any(.status == "passed") then "passed"
                else "skipped" end)}] as $specs
        | [$list | split("\n")[] | capture("^(?<flaky>flaky )?((?<backend>iptables|nftables) )?(?<name>\\[.+)$")
            | select(.backend | . == null or . == $backend) | .name |= unxml] as $entries
        | [$specs[] | select(.result == "failed") | .name] as $failures
        | [$failures[] | select(IN($entries[].name) | not)] as $unlisted
        | ($deploy_rc | tonumber? // null) as $deploy
        | (if $before == null or $after == null then [[], []] else [
            [$before[] | . as $w | ($after | map(select(.uid == $w.uid))[0]) as $now
                | select($now == null or ($w.ready == "True" and $now.ready != "True")) | .name],
            [$after[] | . as $w | select($before | any(.uid == $w.uid) | not) | .name]] end) as [$gone, $new]
        | (if $up | not then ["infra-failure", "up did not succeed"]
            elif $deploy == null then ["infra-failure", "deploy did not run or got cut off"]
            elif ($junit | not) and $deploy != 0 then ["fail", "deploy failed"]
            elif $junit | not then ["infra-failure", "test did not write junit_01.xml"]
            elif ($lines | any(contains("</testsuites>")) | not) then ["infra-failure", "junit_01.xml is incomplete"]
            elif $cut_short then ["infra-failure", "the suite ended early: \($cut_short)"]
            elif $suite_failures | any(setup) then ["infra-failure", "the suite setup failed"]
            elif $specs | all(.result == "skipped") then ["infra-failure", "no specs ran"]
            elif $before == null or $after == null then ["infra-failure", "test did not record the workers"]
            # A worker that only joined late is fine, since up settles for fewer than it asks for
            elif $gone != [] then ["infra-failure", "workers went away or got replaced during the suite"]
            elif $deploy != 0 then ["fail", "deploy failed"]
            elif $unlisted != [] then ["fail", "specs failed that are not on the expected failures list"]
            # Teardown runs after every spec, so it never explains a failed spec, and only keeps the run from passing
            elif $teardown != [] then ["infra-failure", "the suite teardown failed: \($teardown | join(", "))"]
            else ["pass", ""] end) as [$status, $reason]
        | {run_id: $run_id, backend: $backend, cluster: $cluster, status: $status, reason: ($reason | text),
            narrowed: ([$narrowing.focus, $narrowing.skip, $narrowing.skip_extra] | any(. != null)),
            focus: $narrowing.focus, skip: $narrowing.skip, skip_extra: $narrowing.skip_extra,
            commit: ($commit | text), image: ($image.image // "" | sub("^[0-9]{12}\\.dkr\\.ecr\\.[^/]+/"; "") | text),
            digest: $image.digest, kops_version: $kops,
            kubernetes_version: (($package | text) // $kubernetes), test_package_version: ($package | text),
            finished: $finished, suite_seconds: $seconds, test_exit_code: ($test_rc | tonumber? // null),
            passed: ([$specs[] | select(.result == "passed")] | length), failed: ($failures | length),
            skipped: ([$specs[] | select(.result == "skipped")] | length), unlisted_failures: $unlisted,
            expected_failures: [$failures[] | select(IN($entries[].name))],
            unexpected_passes: [$specs[] | select(.result == "passed") | .name
                | select(IN($entries[] | select(.flaky == null) | .name))],
            workers_changed: (if $before == null or $after == null then null else ($gone + $new) != [] end),
            workers_gone: $gone, workers_new: $new}')"
    echo "${summary}" > "${RESULTS_DIR}/summary.json"
    log "Wrote ${RESULTS_DIR#"${REPO_ROOT}/"}"
}

# print_summary prints the status, counts, and spec names from summary.json, which gets published anyway, so that
# it's safe for a public job log even in quiet mode
print_summary() {
    jq -r '"=== [e2e-cloud] \(.cluster): \(.status)\(if .reason then " (\(.reason))" else "" end) ===",
        if .narrowed then "Narrowed, so not a full run: " + ([(.focus // empty | "focus \(.)"),
            (.skip // empty | "skips \(.) instead of skips.txt"), (.skip_extra // empty | "extra skips \(.)")]
            | join(", ")) else empty end,
        "Specs: \(.passed) passed, \(.failed) failed (\(.expected_failures | length) expected), \(.skipped) skipped",
        if .unlisted_failures == [] then empty else "Failed and not on the expected failures list:",
            "  \(.unlisted_failures[])" end,
        if .unexpected_passes == [] then empty else "Passed, so they can come off the expected failures list:",
            "  \(.unexpected_passes[])" end' "${RESULTS_DIR}/summary.json"
}

# upload <file> <key> <content type> <cache control> [aws s3 cp flags] puts one file in E2E_RESULTS_BUCKET, quietly,
# since the CLI's progress lines would print the bucket for every file
upload() {
    aws s3 cp --only-show-errors "$1" "s3://${E2E_RESULTS_BUCKET}/$2" --content-type "$3" --cache-control "$4" "${@:5}"
}

# A run's files never change once they're published, so browsers and CloudFront can keep them for good
cmd_publish() {
    require_run_id
    local summary="${RESULTS_DIR}/summary.json" junit="${RESULTS_DIR}/junit/junit_01.xml" dir
    local forever="public, max-age=31536000, immutable"
    # collect removes summary.json first and writes it last, so it's only here when collect finished
    [[ -s "${summary}" ]] || die "There's no ${summary#"${REPO_ROOT}/"}, since collect didn't finish, so there's" \
        "nothing to publish"
    # Named for the second collect finished, so that publishing a rerun's results never changes files that something
    # already cached, and ci-e2e-cloud.yml builds the same address for its job summary
    dir="runs/$(jq -r '"\(.finished | gsub(":"; ""))-\(.run_id)-\(.backend)"' "${summary}")"
    # The summary goes last, since it's what puts the run in the index, which links the JUnit
    if [[ -s "${junit}" ]]; then
        # It's mostly skipped specs, so it shrinks about 20 times, and browsers unzip it and show it as XML as usual
        mkdir -p "${E2E_WORK_DIR}/publish"
        gzip -9c "${junit}" > "${E2E_WORK_DIR}/publish/junit_01.xml.gz"
        upload "${E2E_WORK_DIR}/publish/junit_01.xml.gz" "${dir}/junit/junit_01.xml" application/xml "${forever}" \
            --content-encoding gzip
    fi
    upload "${summary}" "${dir}/summary.json" application/json "${forever}"
    log "Published ${dir}/"
    publish_index
}

cmd_index() {
    publish_index
}

# publish_index rebuilds index.json, newest run first, and uploads it with index.html. Two backends publishing at once
# can each upload an index that's missing the other's run, which is why the workflow should run index once more after
# both.
publish_index() {
    local scratch="${E2E_WORK_DIR}/index" summary dir id
    # A file that isn't exactly one object with a known status and a finish time isn't one collect wrote, so we leave
    # it out. jq reads the whole file first, so that one with junk after its object adds nothing.
    # shellcheck disable=SC2016 # $dir is jq's, not the shell's
    local record='select(length == 1) | .[0]
        | select((.status | IN("pass", "fail", "infra-failure")) and (.finished | type) == "string")
        | {dir: $dir, backend, status, reason, narrowed: (.narrowed // false), focus, skip, skip_extra, commit, digest,
            finished, suite_seconds, passed, failed, skipped,
            unlisted_failures: (.unlisted_failures // []), expected_failures: (.expected_failures // [] | length),
            unexpected_passes: (.unexpected_passes // [])}'
    rm -rf "${scratch}"
    mkdir -p "${scratch}"
    aws s3 sync --only-show-errors "s3://${E2E_RESULTS_BUCKET}/runs/" "${scratch}/runs" --exclude '*' \
        --include '*/summary.json'
    : > "${scratch}/runs.jsonl"
    for summary in "${scratch}"/runs/*/summary.json; do
        [[ -e "${summary}" ]] || continue
        dir="${summary%/summary.json}"
        dir="${dir##*/}"
        if ! jq -sec --arg dir "${dir}" "${record}" "${summary}" >> "${scratch}/runs.jsonl" 2> /dev/null; then
            log "Skipping runs/${dir}/summary.json, which isn't a summary collect wrote"
        fi
    done
    jq -s --arg generated "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        '{generated: $generated, runs: (sort_by(.finished, .dir) | reverse)}' "${scratch}/runs.jsonl" \
        > "${scratch}/index.json"
    upload "${scratch}/index.json" index.json application/json no-cache
    upload "${REPO_ROOT}/hack/e2e-cloud/index.html" index.html "text/html; charset=utf-8" "public, max-age=300"
    # Most visitors load the page as /, the distribution's default root object, so we drop that copy too
    id="$(aws cloudfront create-invalidation --distribution-id "${E2E_RESULTS_DISTRIBUTION}" --paths / /index.html \
        --query Invalidation.Id --output text)"
    log "Uploaded index.json with $(jq '.runs | length' "${scratch}/index.json") runs, and index.html, and asked" \
        "CloudFront to drop its cached copy of the page (invalidation ${id})"
}

cmd_down() {
    require_run_id
    provider down
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------
SUBCOMMAND="${1:-}"

case "${SUBCOMMAND}" in
    install-tools) run_phase install-tools ;;
    up) run_phase up ;;
    deploy) run_phase deploy ;;
    test) run_phase test ;;
    # Two statements rather than &&, since bash ignores errexit on the left of an &&
    collect)
        run_phase collect
        print_summary
        ;;
    publish) run_phase publish ;;
    index) run_phase index ;;
    down) run_phase down ;;
    *)
        echo "Unknown subcommand: '${SUBCOMMAND}'" >&2
        echo "Usage: $0 {install-tools|up|deploy|test|collect|publish|index|down}" >&2
        exit 1
        ;;
esac
