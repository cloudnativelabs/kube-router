#!/usr/bin/env bash
# hack/e2e-cloud/test-collect.sh - Check the status hack/e2e-cloud.sh collect gives each JUnit file in testdata/collect.
#
# Each fixture is a trimmed junit_01.xml in the shape the suite writes, from two parallel processes. We run collect on
# each one in a work dir where up and deploy succeeded and no worker changed, so that only the JUnit decides the status,
# and compare the status and reason in summary.json with the ones below. It only needs jq, like collect.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXTURES="${REPO_ROOT}/hack/e2e-cloud/testdata/collect"
SCRATCH="$(mktemp -d)"
trap 'rm -rf "${SCRATCH}"' EXIT
failures=0

# check <fixture> <status> <reason> runs collect on <fixture>.xml, where an empty reason means summary.json has none
check() {
    local fixture="$1" want="$2 ($3)" dir="${SCRATCH}/$1" got
    mkdir -p "${dir}/artifacts" "${dir}/test"
    cp "${FIXTURES}/${fixture}.xml" "${dir}/artifacts/junit_01.xml"
    touch "${dir}/up.ok"
    echo 0 > "${dir}/deploy.exit-code"
    echo '[{"name": "i-0fixture", "uid": "fixture", "ready": "True"}]' |
        tee "${dir}/test/workers-before.json" > "${dir}/test/workers-after.json"
    if ! E2E_QUIET=false RUN_ID=fixture BACKEND=iptables E2E_WORK_DIR="${dir}" KUBECONFIG="${dir}/kubeconfig" \
        "${REPO_ROOT}/hack/e2e-cloud.sh" collect > "${dir}/collect.log" 2>&1; then
        echo "FAIL ${fixture}: collect didn't succeed:"
        cat "${dir}/collect.log"
        failures=$((failures + 1))
        return
    fi
    got="$(jq -r '"\(.status) (\(.reason // ""))"' "${dir}/results/summary.json")"
    if [[ "${got}" == "${want}" ]]; then
        echo "ok   ${fixture}: ${got}"
    else
        echo "FAIL ${fixture}: got ${got}, want ${want}"
        failures=$((failures + 1))
    fi
}

check pass pass ""
check spec-failed fail "specs failed that are not on the expected failures list"
check setup-failed infra-failure "the suite setup failed"
check report-before-suite-failed infra-failure "the suite setup failed"
check timed-out infra-failure "the suite ended early: Suite Timeout Elapsed"
check teardown-failed infra-failure "the suite teardown failed: [DeferCleanup (Suite)], [SynchronizedAfterSuite]"
check teardown-and-spec-failed fail "specs failed that are not on the expected failures list"

if ((failures > 0)); then
    echo "${failures} of the fixtures got the wrong status" >&2
    exit 1
fi
