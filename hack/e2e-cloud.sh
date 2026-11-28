#!/usr/bin/env bash
# hack/e2e-cloud.sh - Drive the upstream Kubernetes [sig-network] e2e suite against kube-router on a cloud cluster.
#
# CI runs one subcommand per step, and you can run the same ones from your own machine.
#
# Subcommands (pass exactly one as the first argument):
#   install-tools    Install pinned copies of kops, kubetest2, the kubetest2 kops deployer, and the kops tester into
#                    the work dir. Running it again only installs what's missing.
#   up               Create the cluster with kubetest2 kops --up and wait until it validates: one on-demand
#                    m7i.4xlarge control plane node and four spot workers spread across three zones, with API and
#                    SSH access limited to E2E_ADMIN_ACCESS. It stops if the state store already has a cluster by
#                    that name, but that's a check rather than a lock, so every run needs a RUN_ID of its own.
#   deploy           Point the cluster's kube-router DaemonSet at KUBE_ROUTER_IMAGE by digest, add
#                    --use-nftables-for-netpol=true for nftables, and wait until every kube-router pod is Ready and
#                    runs that digest. It records what it deployed in <work dir>/image.json, and running it again
#                    doesn't add the flag twice.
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
#                                               artifacts and run dir, the cluster's SSH key, and the kubeconfig
#                                               unless you set one
#                                               (default: _output/e2e-cloud/<RUN_ID>-<BACKEND>, so that both
#                                               backends can run at once)
#   E2E_QUIET             true | false          Write each subcommand's output to <work dir>/logs/<subcommand>.log
#                                               and only print which one ran and whether it succeeded, since job logs
#                                               in a public repo are public (default: $GITHUB_ACTIONS, or false)
#   E2E_ADMIN_ACCESS      a.b.c.d[/32]          The one IPv4 address that up limits the cluster's API and SSH access
#                                               to. The API load balancer is IPv4 only, so an IPv6 address would
#                                               lock you out (default: this machine's public IPv4 address, looked up
#                                               over IPv4)
#   KUBECONFIG            path                  A file of its own, never a list or ~/.kube/config, since kops writes
#                                               the cluster's admin credentials into it (default: <work dir>/kubeconfig)
#   AWS_PROFILE           profile               The AWS credentials kops and kubetest2 use (default: unset)
#   AWS_REGION            region                (default: us-east-2)
#   KOPS_VERSION          vX.Y.Z                (default: v1.36.2)
#   KUBERNETES_VERSION    vX.Y.Z                What the cluster runs, no newer than KOPS_VERSION's minor version
#                                               (default: v1.36.7)
#   KOPS_STATE_STORE      s3://bucket           (default: s3://kube-router-kops-state-696277998595, the CI
#                                               account's)
#   KUBE_ROUTER_IMAGE     repo:tag | repo@sha256:digest
#                                               What deploy runs. A tag has to be on Docker Hub, and deploy looks it
#                                               up once and uses its digest, while a digest can be from any registry
#                                               and gets used as is (default: cloudnativelabs/kube-router-git:master,
#                                               which kube-router's CI pushes on every merge)
#
# KOPS_DISCOVERY_STORE is always empty, whatever you set it to, since pipeline clusters don't have an OIDC discovery
# store, and the kubetest2 kops deployer creates a public bucket for one on every run when the variable is unset.
# KUBECACHEDIR always points into the work dir, so that kubectl's cache stays out of ~/.kube.
#
# A local run against the CI account uses the pipeline's own role, a RUN_ID of its own, and one kubeconfig per
# backend, and runs each subcommand something like the following:
#
#   export BACKEND=nftables RUN_ID=alice-1
#   AWS_PROFILE=kube-router-ci-integration KUBECONFIG=/tmp/kubeconfig-nftables hack/e2e-cloud.sh install-tools
#   AWS_PROFILE=kube-router-ci-integration KUBECONFIG=/tmp/kubeconfig-nftables hack/e2e-cloud.sh up
#   AWS_PROFILE=kube-router-ci-integration KUBECONFIG=/tmp/kubeconfig-nftables hack/e2e-cloud.sh deploy
#   AWS_PROFILE=kube-router-ci-integration KUBECONFIG=/tmp/kubeconfig-nftables hack/e2e-cloud.sh down
#
# install-tools needs go, git, and curl, up also needs ssh-keygen for the cluster's SSH key, deploy needs curl, jq,
# and kubectl, and nothing needs sudo, since every tool we install lands in the work dir.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ---------------------------------------------------------------------------
# Configuration (env with defaults)
# ---------------------------------------------------------------------------
PROVIDER="${PROVIDER:-kops}"
BACKEND="${BACKEND:-iptables}"
RUN_ID_GIVEN="${RUN_ID:-${GITHUB_RUN_ID:-}}"
RUN_ID="${RUN_ID_GIVEN:-local}"
E2E_QUIET="${E2E_QUIET:-${GITHUB_ACTIONS:-false}}"
E2E_ADMIN_ACCESS="${E2E_ADMIN_ACCESS:-}"
# kube-router-infra scoped the CI role's IAM permissions to what this kops version calls, so recheck them on a bump
KOPS_VERSION="${KOPS_VERSION:-v1.36.2}"
# The newest 1.36 patch release, since kops supports Kubernetes up to its own minor version (up checks that, since the
# kubetest2 deployer turns off kops's own check)
KUBERNETES_VERSION="${KUBERNETES_VERSION:-v1.36.7}"
CLUSTER_NAME="e2e-${RUN_ID}-${BACKEND}.k8s.local"
export AWS_REGION="${AWS_REGION:-us-east-2}"
# Three zones put the workers in three subnets, so that the suite covers kube-router's overlay and not just direct
# routing
KOPS_ZONES="${AWS_REGION}a,${AWS_REGION}b,${AWS_REGION}c"
export KOPS_STATE_STORE="${KOPS_STATE_STORE:-s3://kube-router-kops-state-696277998595}"
# Set but empty, since the kubetest2 kops deployer creates a discovery bucket when the variable is unset, and passes
# any other value to kops create cluster as a discovery store
export KOPS_DISCOVERY_STORE=""
KUBE_ROUTER_IMAGE="${KUBE_ROUTER_IMAGE:-cloudnativelabs/kube-router-git:master}"
NFTABLES_FLAG="--use-nftables-for-netpol=true"

E2E_WORK_DIR="${E2E_WORK_DIR:-${REPO_ROOT}/_output/e2e-cloud/${RUN_ID}-${BACKEND}}"
[[ "${E2E_WORK_DIR}" == /* ]] || E2E_WORK_DIR="${PWD}/${E2E_WORK_DIR}"
TOOLS_DIR="${E2E_WORK_DIR}/tools/kops-${KOPS_VERSION}"
LOG_DIR="${E2E_WORK_DIR}/logs"
# We always set KUBECONFIG, so that nothing we run falls back to ~/.kube/config
export KUBECONFIG="${KUBECONFIG:-${E2E_WORK_DIR}/kubeconfig}"
[[ "${KUBECONFIG}" == /* ]] || KUBECONFIG="${PWD}/${KUBECONFIG}"
# kubectl caches API discovery and responses under ~/.kube/cache unless this says otherwise
export KUBECACHEDIR="${E2E_WORK_DIR}/kube-cache"
# What deploy deployed, for collect's summary.json
IMAGE_FILE="${E2E_WORK_DIR}/image.json"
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

# validate_names checks BACKEND and RUN_ID, which the work dir's path and the cluster's DNS name are built from
validate_names() {
    case "${BACKEND}" in
        iptables | nftables) ;;
        *) die "Unknown BACKEND '${BACKEND}', expected iptables or nftables" ;;
    esac
    if [[ ! "${RUN_ID}" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]]; then
        die "RUN_ID '${RUN_ID}' can only have lowercase letters, digits, and dashes, and no dash at either end"
    fi
}

validate_config() {
    validate_names
    case "${PROVIDER}" in
        kops) ;;
        *) die "Unknown PROVIDER '${PROVIDER}', expected kops" ;;
    esac
    case "${E2E_QUIET}" in
        true | false) ;;
        *) die "E2E_QUIET has to be true or false, got '${E2E_QUIET}'" ;;
    esac
    # With a list, kops could write the cluster's credentials into any of its files, ~/.kube/config included
    if [[ "${KUBECONFIG}" == *:* ]]; then
        die "KUBECONFIG has to be a single file, got '${KUBECONFIG}'"
    fi
    # kubetest2 splits its --env values on commas, so kops would get a different KUBECONFIG than ours
    if [[ "${KUBECONFIG}" == *,* ]]; then
        die "KUBECONFIG can't have a comma in it, got '${KUBECONFIG}'"
    fi
    # client-go finds the default kubeconfig under HOME, and would look in the current directory without it
    [[ -n "${HOME:-}" ]] || die "HOME has to be set, since kops finds the default kubeconfig under it"
    # kops writes the cluster's admin credentials into KUBECONFIG, and down removes them, so it can't be the file
    # everything else on this machine uses, under any name. -ef also catches a hard link.
    local kubeconfig default="${HOME}/.kube/config"
    kubeconfig="$(canonical_path "${KUBECONFIG}")" || die "KUBECONFIG has a symlink loop in it, got '${KUBECONFIG}'"
    if [[ "${KUBECONFIG}" -ef "${default}" || "${kubeconfig}" == "$(canonical_path "${default}")" ]]; then
        die "KUBECONFIG can't be your default kubeconfig (~/.kube/config), so give the run a file of its own"
    fi
    # Whenever client-go loads a kubeconfig, KUBECONFIG or not, it copies ~/.kube/.kubeconfig to ~/.kube/config if only
    # the old one exists (both checked with stat, which follows symlinks), so we don't run kops while that's the case
    if [[ ! -e "${default}" && -e "${HOME}/.kube/.kubeconfig" ]]; then
        die "Move or remove ~/.kube/.kubeconfig first, since kops would copy it to ~/.kube/config"
    fi
}

# canonical_path prints an absolute path with every symlink along it resolved, a dangling last one included, and any
# parts that don't exist yet kept as they are, like GNU realpath -m (which macOS doesn't have)
canonical_path() {
    local rest="$1" resolved="" part hops=0
    [[ "${rest}" == /* ]] || rest="${PWD}/${rest}"
    while [[ -n "${rest}" ]]; do
        part="${rest%%/*}"
        if [[ "${rest}" == */* ]]; then
            rest="${rest#*/}"
        else
            rest=""
        fi
        case "${part}" in
            "" | .) ;;
            ..) resolved="${resolved%/*}" ;;
            *)
                if [[ -L "${resolved}/${part}" ]]; then
                    # Linux's own limit, so that a symlink loop fails rather than spinning
                    ((++hops <= 40)) || return 1
                    part="$(readlink "${resolved}/${part}")" || return 1
                    [[ "${part}" == /* ]] && resolved=""
                    rest="${part}/${rest}"
                else
                    resolved="${resolved}/${part}"
                fi
                ;;
        esac
    done
    echo "${resolved:-/}"
}

# require_run_id stops up and down from using the "local" default, since two runs that share a name delete each
# other's clusters
require_run_id() {
    if [[ -z "${RUN_ID_GIVEN}" ]]; then
        die "Set RUN_ID to something no one else uses (your name and a number, say), and use the same one for every" \
            "phase of this run"
    fi
}

# is_ipv4 succeeds for a dotted quad with every octet from 0 to 255 and no leading zeros
is_ipv4() {
    local re="(0|[1-9][0-9]{0,2})" octet
    [[ "$1" =~ ^${re}\.${re}\.${re}\.${re}$ ]] || return 1
    for octet in "${BASH_REMATCH[@]:1}"; do
        ((octet <= 255)) || return 1
    done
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
    # Until BACKEND and RUN_ID check out, we have neither a safe log path nor a cluster name to print, and we don't
    # say what's wrong with them here, since this output may be public
    if ! (validate_names) > /dev/null 2>&1; then
        log "${phase} FAILED, since BACKEND or RUN_ID isn't valid"
        return 1
    fi
    local logfile="${LOG_DIR}/${phase}.log" start=${SECONDS} rc
    log "${phase} for ${CLUSTER_NAME}, logging to ${logfile#"${REPO_ROOT}/"}"
    if ! mkdir -p "${LOG_DIR}" 2> /dev/null; then
        log "${phase} FAILED, since its log directory couldn't be created"
        return 1
    fi
    # We open the log exactly once, on fd 3, with the shell's own error (which has the full path in it) thrown away.
    # >| truncates even under noclobber, and command keeps a failed exec from exiting the shell in POSIX mode.
    if ! { command exec 3>| "${logfile}"; } 2> /dev/null; then
        log "${phase} FAILED, since its log couldn't be opened"
        return 1
    fi
    # Bash ignores errexit inside anything run as a condition, so we run the phase in a subshell of its own rather
    # than under "|| rc=$?". The phase only gets the log as stdout and stderr, not fd 3 itself.
    set +e
    (
        set -e
        validate_config
        "${fn}"
    ) >&3 2>&3 3>&-
    rc=$?
    exec 3>&-
    set -e
    local took="$(((SECONDS - start) / 60))m$(((SECONDS - start) % 60))s"
    if ((rc == 0)); then
        log "${phase} succeeded in ${took}"
    else
        log "${phase} FAILED (exit ${rc}) after ${took}"
    fi
    return "${rc}"
}

# provider runs PROVIDER's provider_<name>_<phase> function. Only the phases that depend on how the cluster gets built
# go through here, since the rest only need a kubeconfig and are shared.
provider() {
    local fn="provider_${PROVIDER}_$1"
    if ! declare -F "${fn}" > /dev/null; then
        die "PROVIDER '${PROVIDER}' doesn't implement $1"
    fi
    "${fn}"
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
    # A request timeout also cuts off watches, so this one outlasts --timeout and only bounds the read rollout status
    # makes before it starts watching
    if ! kctl -n kube-system rollout status daemonset/kube-router --timeout="${wait}" --request-timeout=11m; then
        kctl -n kube-system get pods -l k8s-app=kube-router -o wide || true
        die "kube-router didn't finish rolling out on ${CLUSTER_NAME} within ${wait}, see the pods above"
    fi
    local desired pods pod gone ready image args problem checked=0 bad=0
    desired="$(kctl -n kube-system get daemonset kube-router -o jsonpath='{.status.desiredNumberScheduled}')"
    # We check the pod's spec rather than its imageID, since containerd reports whichever digest it first pulled the
    # same image by, which can be an index we never asked for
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

# ---------------------------------------------------------------------------
# kops provider
# ---------------------------------------------------------------------------

# kops_install_binary downloads the kops release into TOOLS_DIR if it isn't there yet, checking it against the
# release's checksum
kops_install_binary() {
    local kops="${TOOLS_DIR}/kops"
    if [[ ! -x "${kops}" ]]; then
        local os arch
        os="$(uname -s | tr '[:upper:]' '[:lower:]')"
        case "$(uname -m)" in
            x86_64 | amd64) arch=amd64 ;;
            aarch64 | arm64) arch=arm64 ;;
            *) die "No kops release for architecture $(uname -m)" ;;
        esac
        local url="https://github.com/kubernetes/kops/releases/download/${KOPS_VERSION}/kops-${os}-${arch}"
        log "Installing kops ${KOPS_VERSION} into ${TOOLS_DIR#"${REPO_ROOT}/"}"
        mkdir -p "${TOOLS_DIR}"
        # -f so that a bad version fails here, rather than saving the 404 page as the binary
        curl -fsSL --retry 3 -o "${kops}.download" "${url}"
        local want got
        want="$(curl -fsSL --retry 3 "${url}.sha256" | awk '{print $1}')"
        # Some macOS releases ship shasum but not sha256sum
        if command -v sha256sum > /dev/null 2>&1; then
            got="$(sha256sum "${kops}.download" | awk '{print $1}')"
        else
            got="$(shasum -a 256 "${kops}.download" | awk '{print $1}')"
        fi
        if [[ -z "${want}" || "${want}" != "${got}" ]]; then
            die "Checksum mismatch for ${url}: want '${want}', got '${got}'"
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
    # Up to nine digits and no leading zeros, so that Bash's arithmetic can't wrap or read one as octal
    local n="(0|[1-9][0-9]{0,8})"
    if [[ ! "${KUBERNETES_VERSION}" =~ ^v${n}\.${n}\.${n}$ ]]; then
        die "KUBERNETES_VERSION has to look like vX.Y.Z, got '${KUBERNETES_VERSION}'"
    fi
    local k8s_major="${BASH_REMATCH[1]}" k8s_minor="${BASH_REMATCH[2]}"
    if [[ ! "${KOPS_VERSION}" =~ ^v${n}\.${n}\. ]]; then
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
        --control-plane-size=m7i.4xlarge
        --node-count=4
        --node-size="m7i.2xlarge,m6i.2xlarge,m5.2xlarge"
    )
    # kops create cluster has no flags for spot, so the deployer sets these on every worker group with kops edit
    # instancegroup --set, before anything gets created
    local spot=(
        spec.mixedInstancesPolicy.onDemandBase=0
        spec.mixedInstancesPolicy.onDemandAboveBase=0
        spec.mixedInstancesPolicy.spotAllocationStrategy=capacity-optimized
    )
    local tmp="${E2E_WORK_DIR}/tmp"
    # Bash ignores errexit in anything run as a condition, which is how our callers run us
    mkdir -p "${tmp}" || return
    TMPDIR="${tmp}" kubetest2 kops -v=2 \
        --cloud-provider=aws \
        --cluster-name="${CLUSTER_NAME}" \
        --kops-binary-path="${TOOLS_DIR}/kops" \
        --create-args="${create_args[*]}" \
        "${spot[@]/#/--node-instance-group-overrides=}" \
        --env="KUBECONFIG=${KUBECONFIG}" \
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
    log "Creating ${CLUSTER_NAME} with Kubernetes ${KUBERNETES_VERSION} in ${KOPS_ZONES}, with API and SSH access" \
        "limited to ${admin_access}"
    # The deployer passes this to kops create cluster as --admin-access, which kops also uses for SSH, since we don't
    # set --ssh-access
    if ! kops_kubetest2 --up --kubernetes-version="${KUBERNETES_VERSION}" --validation-wait="${wait}" \
        --admin-access="${admin_access}"; then
        die "kubetest2 kops --up failed for ${CLUSTER_NAME} (a cluster that doesn't validate within ${wait} counts)," \
            "see its output above"
    fi
    # The deployer only logs it when kops validate cluster exits 2 (it found failures but didn't hit an error), and
    # still exits 0, so we check once more ourselves
    if ! kops validate cluster --name "${CLUSTER_NAME}"; then
        die "kops validate cluster failed for ${CLUSTER_NAME} after up, see its output above"
    fi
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

# ---------------------------------------------------------------------------
# Subcommand implementations
# ---------------------------------------------------------------------------
cmd_install_tools() {
    provider install_tools
}

cmd_up() {
    require_run_id
    provider up
}

cmd_deploy() {
    require_run_id
    resolve_image
    log "Deploying ${DEPLOY_IMAGE} to ${CLUSTER_NAME}"
    provider deploy
    # We record it as soon as the cluster has it, so that a deploy that fails later still says what it tried
    jq -n --arg requested "${KUBE_ROUTER_IMAGE}" --arg image "${DEPLOY_IMAGE}" \
        '{requested: $requested, image: $image, digest: ($image | sub("^.*@"; ""))}' > "${IMAGE_FILE}"
    wait_for_kube_router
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
    down) run_phase down ;;
    *)
        echo "Unknown subcommand: '${SUBCOMMAND}'" >&2
        echo "Usage: $0 {install-tools|up|deploy|down}" >&2
        exit 1
        ;;
esac
