FROM rust:1.100.1-alpine3.24@sha256:8dff9d92dbf2ec89a5f1dca2cc9f1e8fff245268023e8697a1c219c5c175f31d AS build
ARG CARGO_BUILD_JOBS
WORKDIR /src
COPY rust-toolchain.toml ./
# The base image holds one toolchain without the components that the file asks for, so rustup would download them.
RUN grep -Fqx "channel = \"${RUST_VERSION}\"" rust-toolchain.toml \
    || { echo "rust-toolchain.toml does not name the Rust version of the base image, ${RUST_VERSION}" >&2; exit 1; } \
    && rm rust-toolchain.toml
COPY LICENSE Cargo.toml Cargo.lock ./
COPY container/THIRD-PARTY-NOTICES.txt container/musl-COPYRIGHT.txt container/
COPY crates crates
RUN --mount=type=cache,id=fakedoor-cargo-registry,sharing=locked,target=/usr/local/cargo/registry \
    cargo build --release --locked --package fakedoor-cli
RUN mkdir -p /image/ca /image/licenses \
    && install -m 0755 target/release/fakedoor /image/fakedoor \
    && install -m 0644 LICENSE container/THIRD-PARTY-NOTICES.txt container/musl-COPYRIGHT.txt \
        crates/fakedoor-graph/tables/*-LICENSE.txt /image/licenses/ \
    && install -m 0644 "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" /image/licenses/rust-library-COPYRIGHT.html

FROM scratch
LABEL org.opencontainers.image.title="fakedoor" \
    org.opencontainers.image.description="An unofficial Microsoft Entra ID emulator for CI. Its signing keys are public, so no system with real data may trust them." \
    org.opencontainers.image.licenses="AGPL-3.0-or-later" \
    org.opencontainers.image.source="https://github.com/g-whiz/fakedoor"
COPY --from=build /image/fakedoor /fakedoor
COPY --from=build /image/licenses /licenses
# A new named volume takes over the owner of this directory, so the user below can write the CA file to it.
COPY --from=build --chown=65532:65532 /image/ca /ca
ENV FAKEDOOR_BIND=0.0.0.0:8443
EXPOSE 8443
USER 65532:65532
HEALTHCHECK --start-period=10s --start-interval=1s --interval=5s --timeout=5s --retries=3 CMD ["/fakedoor", "--check-health"]
ENTRYPOINT ["/fakedoor"]
