# Build from the repository root:  docker build -f relay/Dockerfile -t agentconnect-relay .

FROM rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS build
# The openmls git dependency is fetched with the git CLI, and network
# operations are retried (a build stage only: nothing of it is in the image).
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true CARGO_NET_RETRY=10
# rust-toolchain.toml asks for components a build doesn't need: build with the
# toolchain the image already has (RUST_VERSION is the image's).
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}
WORKDIR /src
COPY . .
# The source revision /metrics reports (agentconnect_relay_build_info); the
# release passes it, .git is not in the build context.
ARG REVISION=unknown
RUN AGENTCONNECT_REVISION="$REVISION" cargo build --release --locked -p agentconnect-relay \
 && install -d -m 0700 /data-skel \
 && d="usr/lib/$(gcc -dumpmachine)" \
 && mkdir -p "/out/$d" \
 && cp -L "$(gcc -print-file-name=libgcc_s.so.1)" "/out/$d/" \
 && scripts/image-licences.sh agentconnect-relay /out/usr/share/doc/agentconnect

# base-nossl: glibc and the CA bundle, no libssl3. The binary links no system
# OpenSSL (SQLCipher uses a vendored, static one); libgcc_s comes from the build
# stage. Debian 13: distroless stopped building the Debian 12 image in August
# 2026, so it never got the glibc fix (CVE-2026-136270). The builder's older
# glibc is fine: a binary linked against it runs on a newer one.
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
COPY --from=build /out/ /
COPY --from=build /src/target/release/agentconnect-relay /usr/local/bin/agentconnect-relay
COPY --from=build --chown=65532:65532 /data-skel /data
ENV AC_RELAY_ADDR=0.0.0.0:8080 \
    AC_RELAY_DB=/data/relay.db
# AC_RELAY_HOST must be set to the public host name clients connect to.
VOLUME ["/data"]
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/agentconnect-relay"]
