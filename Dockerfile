FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p email-vc-server -p email-vc-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/email-vc-server /usr/local/bin/email-vc-server
COPY --from=build /src/target/release/email-vc-cli /usr/local/bin/email-vc-cli
EXPOSE 8080
ENTRYPOINT ["email-vc-server"]
CMD ["serve"]
