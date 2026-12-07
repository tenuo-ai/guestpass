# syntax=docker/dockerfile:1

# The compiler runs on the machine that builds, whatever the image is for:
# an image for another architecture is cross-compiled, not emulated.
FROM --platform=$BUILDPLATFORM rust:1.91.1-bookworm AS build
ARG TARGETARCH
ARG BUILDARCH
WORKDIR /source
# Rust's library for the image's architecture, and a C compiler for it
# when that is not the builder's own (one dependency compiles C).
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) triple=x86_64-unknown-linux-gnu; gnu=x86-64-linux-gnu; cc=x86_64-linux-gnu-gcc ;; \
      arm64) triple=aarch64-unknown-linux-gnu; gnu=aarch64-linux-gnu; cc=aarch64-linux-gnu-gcc ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    echo "$triple" > /triple; \
    rustup target add "$triple"; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends "gcc-$gnu" "libc6-dev-$TARGETARCH-cross"; \
      rm -rf /var/lib/apt/lists/*; \
      echo "$cc" > /cross-cc; \
    fi
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# The guides the gateway shows on its site are these files.
COPY docs ./docs
COPY deploy/gateway/README.md ./deploy/gateway/README.md
# The sample project of `guestpass demo` is built into the binary.
COPY deploy/demo/project ./deploy/demo/project
# The gateway says which commit it was built from. The build has no
# repository to read that from, so it is passed in:
# --build-arg GUESTPASS_GIT_COMMIT=$(git rev-parse --short=12 HEAD)
ARG GUESTPASS_GIT_COMMIT=""
# Cargo's downloads and its build folder are kept between builds, so a
# change to guestpass compiles guestpass again and not its dependencies.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/source/target,id=guestpass-target-$TARGETARCH,sharing=locked \
    set -eu; \
    triple=$(cat /triple); \
    if [ -f /cross-cc ]; then \
      cc=$(cat /cross-cc); \
      export "CARGO_TARGET_$(echo "$triple" | tr 'a-z-' 'A-Z_')_LINKER=$cc"; \
      export "CC_$(echo "$triple" | tr - _)=$cc"; \
    fi; \
    cargo build --locked --release -p guestpass --target "$triple"; \
    cp "target/$triple/release/guestpass" /guestpass

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /guestpass /usr/local/bin/guestpass
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["guestpass", "gateway"]
