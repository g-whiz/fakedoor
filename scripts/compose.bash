# shellcheck shell=bash
# What image-tests and contract-tests share: each compose example runs as a project of its own and is removed at the end.
# Source it after set -euo pipefail and after setting root and project.

: "${root:?}" "${project:?}"
export FAKEDOOR_IMAGE="${FAKEDOOR_IMAGE:-fakedoor}"

compose() {
    local mode="$1"
    shift
    docker compose --progress quiet --project-name "${project}-${mode}" --file "${root}/container/mode-${mode}.compose.yaml" "$@"
}

emulator_log() {
    compose "$1" logs --no-log-prefix entra 2>&1
}

# Starts the emulator, and sets emulator to its container and network to its
# network. Refuses a network with outside access, because a client could then
# reach the real login host.
start_emulator() {
    local mode="$1"
    network="${project}-${mode}_private"
    if ! compose "${mode}" up --detach --wait entra; then
        printf '%s: the emulator of mode %s did not start:\n' "${0##*/}" "${mode}" >&2
        emulator_log "${mode}" >&2 || true
        return 1
    fi
    if [[ "$(docker network inspect --format '{{.Internal}}' "${network}")" != "true" ]]; then
        printf '%s: the network of mode %s has outside access, so no client may run on it\n' "${0##*/}" "${mode}" >&2
        return 1
    fi
    emulator="$(compose "${mode}" ps --quiet entra)"
}

# Checks every step itself, because errexit does not apply when a caller handles the status.
stop_emulator() {
    local mode="$1" state
    if ! compose "${mode}" stop entra; then
        printf '%s: cannot stop the emulator of mode %s\n' "${0##*/}" "${mode}" >&2
        return 1
    fi
    state="$(docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' "${emulator}")" || return 1
    if [[ "${state}" != "exited 0" ]]; then
        printf '%s: after its stop, the emulator of mode %s has the state "%s" and not "exited 0":\n' "${0##*/}" "${mode}" "${state}" >&2
        emulator_log "${mode}" >&2 || true
        return 1
    fi
}

# Removes the given containers first, because Docker keeps a network that one of
# them uses. A second Ctrl-C does not reach the Docker clients in a session of
# their own, which macOS cannot give them.
remove_emulators() {
    local mode output own_session=(env)
    ! command -v setsid >/dev/null 2>&1 || own_session=(setsid --wait)
    "${own_session[@]}" docker rm --force --volumes "$@" >/dev/null 2>&1 || true
    for mode in a b; do
        if ! output="$("${own_session[@]}" docker compose --project-name "${project}-${mode}" \
            --file "${root}/container/mode-${mode}.compose.yaml" down --volumes --timeout 0 2>&1)"; then
            printf '%s: cannot remove the compose project %s-%s: %s\n' "${0##*/}" "${project}" "${mode}" "${output}" >&2
        fi
    done
}
