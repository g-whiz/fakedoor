set positional-arguments
set shell := ["bash", "-euo", "pipefail", "-c"]

# The emulator reads this variable, so a value in the shell of a developer would change the result of a test.
unexport FAKEDOOR_BIND

# CI is set by GitHub Actions. There, ${CI:+--locked} makes a stale Cargo.lock an error instead of resolving again.

# List the available recipes
default:
    @just --list --unsorted

# Run every check: prose, shell, the self-tests of the checkers and of the merge script, spelling, TOML formatting, workflows, references to project documents, the error catalogue, and the Rust checks
[group('checks')]
check: check-prose check-shell check-commit-message-self-test check-prose-self-test check-rust-comments-self-test check-doc-headings-self-test check-workflow-pins-self-test check-doc-references-self-test check-error-catalogue-self-test graph-tables-self-test merge-branch-self-test check-typos check-toml check-workflows check-workflow-pins check-doc-references check-error-catalogue check-rust

# Check the prose of Markdown files and of Rust documentation comments in the given files, or in every Markdown and Rust file when none are given
[group('checks')]
[no-cd]
[no-exit-message]
check-prose *paths:
    @python3 -I "{{ justfile_directory() }}/scripts/check-prose" "$@"

# Check that the prose checker reports exactly the expected findings on its fixtures
[group('checks')]
check-prose-self-test:
    @python3 -I scripts/self-test-checker check-prose

# Run shellcheck on every shell script and on the shell inside every recipe
[group('checks')]
check-shell:
    @scripts/check-shell

# Check a commit message file for attribution, email addresses, non-ASCII text, and subject format
[group('checks')]
[no-cd]
[no-exit-message]
check-commit-message *file:
    @python3 -I "{{ justfile_directory() }}/scripts/check-commit-message" "$@"

# Check that the author and committer addresses of the commits that a push would publish, or of the commits in a range, are noreply addresses of GitHub. With --user, check user.email
[group('checks')]
check-commit-addresses *range:
    @scripts/check-commit-addresses "$@"

# Check that the commit message checker accepts a clean message and rejects attribution and email addresses
[group('checks')]
check-commit-message-self-test:
    #!/usr/bin/env bash
    set -euo pipefail
    work="$(mktemp -d)"
    trap 'rm -rf -- "${work}"' EXIT
    message="${work}/message"
    printf '%s\n' 'Add the token endpoint' '' 'Pin just@1.59.0 for user@login.example and user@mail.test.' \
        'Clone git@github.com:owner/repository.git without a link to claude.ai.' \
        'Signed-off-by: Someone <1+someone@users.noreply.github.com>' >"${message}"
    python3 -I scripts/check-commit-message "${message}"
    for case in 'attribution line|Co-Authored-By: Someone <someone@example.com>' \
        'attribution line|Generated  with Claude' 'attribution line|Claude Code: generated with care' \
        'attribution line|Assisted-by: Claude' 'attribution line|See https://claude.ai/share/1' \
        'email address|Signed-off-by: Someone <someone@mail.invalid>' \
        'email address|Ask someone@example.com.invalid' 'email address|Ask not-git@github.com'; do
        printf '%s\n' 'Add the token endpoint' '' "${case#*|}" >"${message}"
        status=0
        output="$(python3 -I scripts/check-commit-message "${message}")" || status=$?
        if [[ ${status} -ne 1 || "${output}" != "${message}:3: ${case%%|*}"* ]]; then
            printf 'check-commit-message gave status %s and the output "%s" for the line: %s\n' "${status}" "${output}" "${case#*|}" >&2
            exit 1
        fi
    done
    printf 'check-commit-message self-test passed\n'

# Check that Rust source holds only API documentation and no other comments, in the given files or in every Rust file when none are given
[group('checks')]
[no-cd]
[no-exit-message]
check-rust-comments *paths:
    @python3 -I "{{ justfile_directory() }}/scripts/check-rust-comments" "$@"

# Check that the Rust comment checker reports exactly the expected findings on its fixtures
[group('checks')]
check-rust-comments-self-test:
    @python3 -I scripts/self-test-checker check-rust-comments

# Check the names and order of the headings in item documentation, in the given files or in every Rust file when none are given
[group('checks')]
[no-cd]
[no-exit-message]
check-doc-headings *paths:
    @python3 -I "{{ justfile_directory() }}/scripts/check-doc-headings" "$@"

# Check that the heading checker reports exactly the expected findings on its fixtures
[group('checks')]
check-doc-headings-self-test:
    @python3 -I scripts/self-test-checker check-doc-headings

# Check every GitHub Actions workflow with actionlint
[group('checks')]
check-workflows:
    actionlint

# Check that every workflow and composite action pins each action to a full commit SHA, and that every workflow avoids pull_request_target and grants read access only, except for the job that pushes the image, in the given files or in every one when none are given
[group('checks')]
[no-cd]
[no-exit-message]
check-workflow-pins *paths:
    @python3 -I "{{ justfile_directory() }}/scripts/check-workflow-pins" "$@"

# Check that the workflow pin checker reports exactly the expected findings on its fixtures
[group('checks')]
check-workflow-pins-self-test:
    @python3 -I scripts/self-test-checker check-workflow-pins

# Check that code and configuration cite no project document, section, or rule identifier, in the given files or in every Rust, TOML, YAML, and JSON file, the justfile, and every file under scripts/ except the cases of this checker when none are given
[group('checks')]
[no-cd]
[no-exit-message]
check-doc-references *paths:
    @python3 -I "{{ justfile_directory() }}/scripts/check-doc-references" "$@"

# Check that the document reference checker reports exactly the expected findings on its fixtures
[group('checks')]
check-doc-references-self-test:
    @python3 -I scripts/self-test-checker check-doc-references

# Check that the errors in the code are those of the error tables in the project documents, and that a test has the code of each
[group('checks')]
[no-exit-message]
check-error-catalogue:
    @python3 -I scripts/check-error-catalogue

# Check that the error catalogue checker reports exactly the expected findings on its fixtures
[group('checks')]
check-error-catalogue-self-test:
    @python3 -I scripts/self-test-checker check-error-catalogue

# Install the pre-commit, commit-msg, and pre-push git hooks
[group('checks')]
hooks-install:
    pre-commit install

# Merge the pull request of BRANCH in two runs: replace its commits with one squash commit for CI to test, then push that commit to main, update the local main, and remove the worktree and the branch. Run it from the main checkout, and again after a failure
[group('git')]
merge BRANCH:
    @scripts/merge-branch "$@"

# Check in throwaway repositories that merge loses no work and reports the state it leaves
[group('git')]
merge-branch-self-test:
    @scripts/self-test-merge-branch

# Format the Rust code of the workspace, every Rust file that git tracks or does not ignore, which includes the files that a crate pulls in with include!, and every TOML file
[group('rust')]
fmt:
    #!/usr/bin/env bash
    set -euo pipefail
    listing="$(mktemp)"
    trap 'rm -f "${listing}"' EXIT
    if ! git ls-files -z --cached --others --exclude-standard -- '*.rs' >"${listing}"; then
        printf '%s\n' "fmt: git ls-files failed, so the Rust files that a crate pulls in with include! cannot be listed." >&2
        exit 1
    fi
    files=()
    while IFS= read -r -d '' file; do
        if [[ -f "${file}" ]]; then
            files+=("${file}")
        fi
    done <"${listing}"
    if [[ "${#files[@]}" -eq 0 ]]; then
        printf '%s\n' "fmt: git ls-files listed no Rust file, so the Rust files that a crate pulls in with include! cannot be listed." >&2
        exit 1
    fi
    cargo fmt --all -- "${files[@]}"
    taplo fmt

# Run the Rust checks: comments, headings, formatting, unused and denied dependencies, licence notices, Clippy, documentation, doctests, and tests
[group('checks')]
check-rust: check-rust-comments check-doc-headings check-fmt check-unused-deps check-deny check-notices check-clippy check-doc check-doctest test

# Check that the Rust code of the workspace and every Rust file that git tracks or does not ignore, which includes the files that a crate pulls in with include!, is formatted
[group('checks')]
check-fmt:
    #!/usr/bin/env bash
    set -euo pipefail
    listing="$(mktemp)"
    trap 'rm -f "${listing}"' EXIT
    if ! git ls-files -z --cached --others --exclude-standard -- '*.rs' >"${listing}"; then
        printf '%s\n' "check-fmt: git ls-files failed, so the Rust files that a crate pulls in with include! cannot be listed." >&2
        exit 1
    fi
    files=()
    while IFS= read -r -d '' file; do
        if [[ -f "${file}" ]]; then
            files+=("${file}")
        fi
    done <"${listing}"
    if [[ "${#files[@]}" -eq 0 ]]; then
        printf '%s\n' "check-fmt: git ls-files listed no Rust file, so the Rust files that a crate pulls in with include! cannot be listed." >&2
        exit 1
    fi
    cargo fmt --all --check -- "${files[@]}"

# Run Clippy on every target and feature of the workspace, failing on any warning
[group('checks')]
check-clippy:
    CARGO_BUILD_WARNINGS=deny cargo clippy ${CI:+--locked} --workspace --all-targets --all-features

# Build the API documentation of the workspace, failing on any rustdoc warning
[group('checks')]
check-doc:
    CARGO_BUILD_WARNINGS=deny cargo doc ${CI:+--locked} --workspace --no-deps --all-features

# Run the doctests of the workspace
[group('checks')]
check-doctest:
    CARGO_BUILD_WARNINGS=deny cargo test ${CI:+--locked} --doc --workspace --all-features

# Run the tests of the workspace
[group('rust')]
test:
    CARGO_BUILD_WARNINGS=deny cargo nextest run ${CI:+--locked} --workspace --all-features --profile default --no-tests=fail

# Check licences, security advisories, duplicate crates, and crate sources with cargo-deny, which needs network access
[group('checks')]
check-deny:
    cargo deny ${CI:+--locked} check

# Check every file of the repository for spelling mistakes
[group('checks')]
check-typos:
    typos

# Check that every TOML file is formatted
[group('checks')]
check-toml:
    taplo fmt --check

# Check the workspace for unused dependencies
[group('checks')]
check-unused-deps:
    cargo machete

# Check that every combination of Cargo features compiles, run by CI only
[group('checks')]
check-features:
    CARGO_BUILD_WARNINGS=deny cargo hack check ${CI:+--locked} --workspace --all-targets --feature-powerset

# Check that the workspace builds with the toolchain of its declared rust-version, run by CI only
[group('checks')]
check-msrv:
    CARGO_BUILD_WARNINGS=deny cargo hack check ${CI:+--locked} --workspace --all-targets --rust-version

# Run the contract tests with MSAL Python and MSAL Go in mode a, mode b, or both when none is given, in containers without a network. Needs Linux, uv, Go, and Docker, and building needs network access. With observations, runs the checks for a real tenant against the emulator instead, and writes the reports to target/contract/observations/
[group('rust')]
contract *MODES:
    @scripts/contract-tests "$@"

# Compare a real test tenant with the emulator: setup or teardown with --tenant and --client, observe or sign-in with --tenant. Contacts Microsoft and changes the tenant, so only the owner runs it. Run setup without options to read every step
[group('tenant')]
[no-exit-message]
tenant *ARGS:
    @UV_PYTHON_INSTALL_DIR="{{ justfile_directory() }}/target/contract/python" \
        UV_PROJECT_ENVIRONMENT="{{ justfile_directory() }}/target/contract/venv" UV_MANAGED_PYTHON=1 \
        PYTHONPATH="{{ justfile_directory() }}/contract/python:{{ justfile_directory() }}/scripts" PYTHONDONTWRITEBYTECODE=1 \
        uv run --quiet --locked --no-build --project "{{ justfile_directory() }}/contract/python" python -m observations "$@"

# Build the container image for the platform of this computer, named fakedoor or as FAKEDOOR_IMAGE says, with further options of docker build when given. CARGO_BUILD_JOBS limits the parallel compiler processes. Needs Docker and network access
[group('image')]
image *OPTIONS:
    docker build --check .
    docker build --build-arg CARGO_BUILD_JOBS --tag "${FAKEDOOR_IMAGE:-fakedoor}" "$@" .

# Test the built image: its files, its user, its health check, the compose examples of mode a and mode b, a supplied certificate, and the shutdown. Needs Docker with Compose, OpenSSL, and network access
[group('image')]
check-image:
    @scripts/image-tests

# Run the contract tests against the built image, in mode a, mode b, or both when none is given. Needs what contract needs, and Compose
[group('image')]
contract-image *MODES:
    @scripts/contract-tests --image "$@"

# Run one step of publishing the image as a pre-release: check TAG, stage IMAGE DIRECTORY, or push REPOSITORY VERSION DIRECTORY. A push cannot be taken back, so only the publishing workflow runs it against a public registry
[group('image')]
[no-exit-message]
publish-image *ARGS:
    @scripts/publish-image "$@"

# Check with throwaway repositories, tiny images, and a registry on this computer that publish-image publishes exactly the images it staged, repeats a push of the same images without a change, and refuses every other tag. Needs Docker with Buildx, and network access for the image of the registry
[group('image')]
publish-image-self-test:
    @scripts/self-test-publish-image

# Write the licence texts of the crates in the binary to container/THIRD-PARTY-NOTICES.txt
[group('image')]
notices:
    @scripts/third-party-notices write

# Check that the licence texts for the image match Cargo.lock, which needs network access
[group('checks')]
[no-exit-message]
check-notices:
    @scripts/third-party-notices check

# Derive the tables of the crate fakedoor-graph from the files that Microsoft publishes on GitHub, at the commits and checksums in crates/fakedoor-graph/modelled.toml, which also lists what is modelled and what is corrected. Needs network access
[group('graph')]
[no-exit-message]
graph-tables:
    @python3 -I scripts/graph-tables write

# Check that the tables of the crate fakedoor-graph are those that graph-tables derives from the published files. Needs network access, run by CI only
[group('checks')]
[no-exit-message]
check-graph-tables:
    @python3 -I scripts/graph-tables check

# Check on a small list and small files that graph-tables derives the expected tables and refuses every mistake
[group('checks')]
graph-tables-self-test:
    @python3 -I scripts/self-test-graph-tables

# Write a coverage report of the tests to target/lcov.info, run by CI only
[group('rust')]
coverage:
    cargo llvm-cov nextest ${CI:+--locked} --workspace --all-features --profile default --no-tests=fail --lcov --output-path target/lcov.info
