# Gokiebox: imagen equivalente a rustdesk/rustdesk-server (docker-classic), pero
# compilando hbbs/hbbr desde este fork. Binarios estaticos musl sobre "scratch",
# mismo WORKDIR /root, asi que reemplaza a la oficial sin cambiar volumenes.
#   docker build -f docker-gk/Dockerfile -t gokiebox/rustdesk-server:1.1.16-gk1 .
FROM rust:1.90-alpine AS build
RUN apk add --no-cache musl-dev gcc g++ make perl pkgconfig git
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin hbbs --bin hbbr \
 && strip target/release/hbbs target/release/hbbr || true

FROM scratch
COPY --from=build /src/target/release/hbbs /usr/bin/hbbs
COPY --from=build /src/target/release/hbbr /usr/bin/hbbr
WORKDIR /root
ENV HOME=/root
LABEL org.opencontainers.image.source="https://github.com/Gokiebox-Latam/rustdesk-server" \
      org.opencontainers.image.licenses="AGPL-3.0" \
      org.opencontainers.image.version="1.1.16-gk1"
