#!/usr/bin/env bash
# hack/e2e-cloud.sh - Drive the upstream Kubernetes [sig-network] e2e suite against kube-router on a cloud cluster.
#
# CI runs one subcommand per step, and you can run the same ones from your own machine.
#
# Subcommands (pass exactly one as the first argument):
#   install-tools    Install pinned copies of kops, kubetest2, the kubetest2 kops deployer, and the kops tester into
#                    the work dir. Running it again only installs what's missing.
#
# Environment variables (all optional):
#   PROVIDER              kops                  What builds the cluster (default: kops, the only one so far)
#   BACKEND               iptables | nftables   (default: iptables)
#   RUN_ID                id                    Lowercase letters, digits, and dashes. The cluster is named
#                                               e2e-<RUN_ID>-<BACKEND>.k8s.local, since the CI account's role only
#                                               allows clusters named e2e-* (default: $GITHUB_RUN_ID, or "local")
#   E2E_WORK_DIR          path                  Where everything a run writes goes: tools, logs, kubetest2's
#                                               artifacts and run dir, and the kubeconfig unless you set one
#                                               (default: _output/e2e-cloud/<RUN_ID>-<BACKEND>, so that both
#                                               backends can run at once)
#   E2E_QUIET             true | false          Write each subcommand's output to <work dir>/logs/<subcommand>.log
#                                               and only print which one ran and whether it succeeded, since job logs
#                                               in a public repo are public (default: $GITHUB_ACTIONS, or false)
#   KUBECONFIG            path                  A single file, never a list (default: <work dir>/kubeconfig, so
#                                               that nothing falls back to ~/.kube/config)
#   AWS_PROFILE           profile               The AWS credentials kops and kubetest2 use (default: unset)
#   AWS_REGION            region                (default: us-east-2)
#   KOPS_VERSION          vX.Y.Z                (default: v1.36.2)
#   KOPS_STATE_STORE      s3://bucket           (default: s3://kube-router-kops-state-696277998595, the CI
#                                               account's)
#   KOPS_DISCOVERY_STORE  s3://bucket           (default: empty, so that the kubetest2 kops deployer doesn't
#                                               create a public discovery bucket for every run)
#
# A local run against the CI account uses the pipeline's own role and one kubeconfig per backend, and runs each
# subcommand something like the following:
#
#   export BACKEND=nftables
#   AWS_PROFILE=kube-router-ci-integration KUBECONFIG=/tmp/kubeconfig-nftables hack/e2e-cloud.sh install-tools
#
# install-tools needs go, git, and curl, and nothing needs sudo, since every tool lands in the work dir.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ---------------------------------------------------------------------------
# Configuration (env with defaults)
# ---------------------------------------------------------------------------
PROVIDER="${PROVIDER:-kops}"
BACKEND="${BACKEND:-iptables}"
RUN_ID="${RUN_ID:-${GITHUB_RUN_ID:-local}}"
E2E_QUIET="${E2E_QUIET:-${GITHUB_ACTIONS:-false}}"
# kube-router-infra scoped the CI role's IAM permissions to what this kops version calls, so recheck them on a bump
KOPS_VERSION="${KOPS_VERSION:-v1.36.2}"
CLUSTER_NAME="e2e-${RUN_ID}-${BACKEND}.k8s.local"
export AWS_REGION="${AWS_REGION:-us-east-2}"
export KOPS_STATE_STORE="${KOPS_STATE_STORE:-s3://kube-router-kops-state-696277998595}"
# Set but empty, since the kubetest2 kops deployer only skips creating a discovery bucket when the variable is set
export KOPS_DISCOVERY_STORE="${KOPS_DISCOVERY_STORE:-}"

E2E_WORK_DIR="${E2E_WORK_DIR:-${REPO_ROOT}/_output/e2e-cloud/${RUN_ID}-${BACKEND}}"
[[ "${E2E_WORK_DIR}" == /* ]] || E2E_WORK_DIR="${PWD}/${E2E_WORK_DIR}"
TOOLS_DIR="${E2E_WORK_DIR}/tools/kops-${KOPS_VERSION}"
LOG_DIR="${E2E_WORK_DIR}/logs"
# We always set KUBECONFIG, so that nothing we run falls back to ~/.kube/config
export KUBECONFIG="${KUBECONFIG:-${E2E_WORK_DIR}/kubeconfig}"
[[ "${KUBECONFIG}" == /* ]] || KUBECONFIG="${PWD}/${KUBECONFIG}"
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

# ---------------------------------------------------------------------------
# Subcommand implementations
# ---------------------------------------------------------------------------
cmd_install_tools() {
    provider install_tools
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------
SUBCOMMAND="${1:-}"

case "${SUBCOMMAND}" in
    install-tools) run_phase install-tools ;;
    *)
        echo "Unknown subcommand: '${SUBCOMMAND}'" >&2
        echo "Usage: $0 {install-tools}" >&2
        exit 1
        ;;
esac
