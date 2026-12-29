# Build from the repository root:  docker build -f directory/Dockerfile -t agentconnect-directory .

FROM rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS build
# The openmls git dependency is fetched with the git CLI, and network
# operations are retried (a build stage only: nothing of it is in the image).
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true CARGO_NET_RETRY=10
# rust-toolchain.toml asks for components a build doesn't need: build with the
# toolchain the image already has (RUST_VERSION is the image's).
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}
WORKDIR /src
COPY . .
# The source revision /metrics reports (agentconnect_directory_build_info); the
# release passes it, .git is not in the build context.
ARG REVISION=unknown
RUN AGENTCONNECT_REVISION="$REVISION" cargo build --release --locked -p agentconnect-directory \
 && d="usr/lib/$(gcc -dumpmachine)" \
 && mkdir -p "/out/$d" \
 && cp -L "$(gcc -print-file-name=libgcc_s.so.1)" "/out/$d/" \
 && scripts/image-licences.sh agentconnect-directory /out/usr/share/doc/agentconnect

# base-nossl: glibc and the CA bundle the owner-file fetch verifies against, no
# libssl3 (TLS is rustls). libgcc_s comes from the build stage. Debian 13:
# distroless stopped building the Debian 12 image in August 2026, so it never got
# the glibc fix (CVE-2026-136270). The builder's older glibc is fine: a binary
# linked against it runs on a newer one.
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
COPY --from=build /out/ /
COPY --from=build /src/target/release/agentconnect-directory /usr/local/bin/agentconnect-directory
# The operator's offline tool, run with an entry point of its own.
COPY --from=build /src/target/release/agentconnect-directory-token /usr/local/bin/agentconnect-directory-token
ENV AC_DIRECTORY_ADDR=0.0.0.0:8090
# AC_DIRECTORY_DB (a postgres:// URL), AC_DIRECTORY_HOST, AC_DIRECTORY_RELAYS (for example relay.example.org)
# and AC_DIRECTORY_TOKEN_KEYS are required. Set AC_DIRECTORY_CLIENT_IP_HEADER with
# AC_DIRECTORY_TRUSTED_PROXIES behind a proxy.
EXPOSE 8090
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/agentconnect-directory"]
