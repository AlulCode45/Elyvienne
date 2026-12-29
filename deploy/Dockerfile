FROM rust:1-slim-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --workspace

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin elyvienne

COPY --from=builder /build/target/release/elyvienne-core /usr/local/bin/elyvienne-core
COPY --from=builder /build/target/release/elyvienne-agent /usr/local/bin/elyvienne-agent
COPY --from=builder /build/target/release/elyvienne /usr/local/bin/elyvienne
COPY --from=builder /build/target/release/elyvienne-fuse /usr/local/bin/elyvienne-fuse
COPY --from=builder /build/target/release/libelyvienne_ffi.so /usr/local/lib/libelyvienne_ffi.so
COPY --from=builder /build/crates/elyvienne-ffi/include/elyvienne.h /usr/local/include/elyvienne.h

RUN ldconfig

USER elyvienne
