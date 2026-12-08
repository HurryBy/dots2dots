FROM rust:1.95-bookworm AS build
WORKDIR /source
COPY . .
RUN cargo build --locked --release -p d2d-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /source/target/release/d2d /usr/local/bin/d2d
USER 65532:65532
EXPOSE 29800/tcp 29801/udp 29802/udp
ENTRYPOINT ["/usr/local/bin/d2d"]
CMD ["relay"]
