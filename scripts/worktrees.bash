# shellcheck shell=bash
# What merge-branch and worktree-prune share. Source it after set -euo pipefail.

# Git exports GIT_DIR and more to a hook in a linked worktree, and they would
# redirect git -C to the wrong worktree.
mapfile -t repository_variables < <(git rev-parse --local-env-vars)
unset "${repository_variables[@]}"

# Descriptor 9 holds the lock. A daemon that git starts, such as git gc or a file
# system monitor, would keep the lock after the script ends. The user's own
# showUntrackedFiles setting could hide untracked files from the checks.
git() {
    command git -c status.showUntrackedFiles=normal "$@" 9>&-
}

# Takes the lock that merge-branch and worktree-prune share, until the script
# ends. Returns 75 when another process holds it.
take_lock() {
    exec 9>"$1/merge-branch.lock"
    flock --nonblock --conflict-exit-code 75 9
}

# Fills the parallel arrays worktree_paths, worktree_refs, and worktree_locks.
# The reference is empty for a detached worktree.
read_worktrees() {
    local field fields=()
    worktree_paths=()
    worktree_refs=()
    worktree_locks=()
    mapfile -d '' -t fields < <(git worktree list --porcelain -z)
    wait "$!" || return 1
    for field in "${fields[@]}"; do
        case "${field}" in
            "worktree "*)
                worktree_paths+=("${field#worktree }")
                worktree_refs+=("")
                worktree_locks+=(false)
                ;;
            "branch "*) worktree_refs[-1]="${field#branch }" ;;
            locked | "locked "*) worktree_locks[-1]=true ;;
        esac
    done
}

# Prints the state file of a rebase or bisect that will move or restore the
# branch $2. Its worktree is detached, so git worktree list does not name the
# branch.
operation_on_branch() {
    local common_dir="$1" branch="$2" directory file
    for directory in "${common_dir}" "${common_dir}"/worktrees/*; do
        for file in rebase-merge/head-name rebase-merge/update-refs rebase-apply/head-name BISECT_START; do
            [[ -f "${directory}/${file}" ]] || continue
            if grep --quiet --line-regexp --fixed-strings -e "refs/heads/${branch}" -e "${branch}" -- "${directory}/${file}"; then
                printf '%s\n' "${directory}/${file}"
                return
            fi
        done
    done
}

# Prints what git worktree remove would lose in the worktree $1, or nothing.
# Build output and empty directories are not a loss.
worktree_loss() {
    local worktree="$1" entry name found entries=() kept=() hidden=()
    [[ -d "${worktree}" ]] || return 0
    mapfile -d '' -t entries < <(git -C "${worktree}" status --porcelain -z --ignored=matching)
    if ! wait "$!"; then
        printf 'git status failed there'
        return
    fi
    for entry in "${entries[@]}"; do
        if [[ "${entry}" != "!! "* ]]; then
            printf 'it has uncommitted or untracked changes'
            return
        fi
        name="${entry#!! }"
        case "/${name}" in
            */target/ | */__pycache__/) ;;
            */)
                found="$(find "${worktree}/${name}" ! -type d -print -quit)" || found=unreadable
                [[ -z "${found}" ]] || kept+=("${name}")
                ;;
            *) kept+=("${name}") ;;
        esac
    done
    # ls-files -v prints a lowercase tag for assume-unchanged, and S or s for
    # skip-worktree. A sparse checkout sets the latter on files that are absent.
    mapfile -d '' -t entries < <(git -C "${worktree}" ls-files -v -z)
    if ! wait "$!"; then
        printf 'git ls-files failed there'
        return
    fi
    for entry in "${entries[@]}"; do
        [[ "${entry}" == [[:lower:]S]" "* ]] || continue
        name="${entry:2}"
        [[ ! -e "${worktree}/${name}" && ! -L "${worktree}/${name}" ]] || hidden+=("${name}")
    done
    if [[ ${#hidden[@]} -gt 0 ]]; then
        printf 'it has files marked assume-unchanged or skip-worktree, whose edits git status does not show:'
        printf ' %q' "${hidden[@]}"
        return
    fi
    if [[ ${#kept[@]} -gt 0 ]]; then
        printf 'it has ignored files:'
        printf ' %q' "${kept[@]}"
    fi
}
