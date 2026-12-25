# shellcheck shell=bash
# What publish-image and self-test-publish-image share: a registry in a container on this computer.
# Source it after set -euo pipefail and after defining fail. The caller removes the container that registry names.

registry_image="registry:3.1.5@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586"
registry=""
address=""

# The registry has no volume that outlives its container, so nothing of an earlier run can get into an image.
create_registry() {
    registry="$(docker create --publish 127.0.0.1::5000 --env OTEL_TRACES_EXPORTER=none "${registry_image}")"
}

# Sets address to the host and port of the registry.
start_registry() {
    local attempt
    # Docker can choose a port that another program has just taken, and chooses another one on the next start.
    for attempt in 1 2 3 4 5; do
        ! docker start "${registry}" >/dev/null || break
        ((attempt < 5)) || fail "the local registry does not start"
    done
    address="$(docker port "${registry}" 5000/tcp)"
    curl --fail --silent --show-error --output /dev/null --retry 30 --retry-delay 1 --retry-all-errors "http://${address}/v2/" ||
        fail "the local registry does not answer"
}
