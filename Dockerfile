FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS frontend
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS backend
ARG CARGO_BUILD_JOBS
WORKDIR /build
COPY . .
COPY --from=frontend /build/frontend/dist/ frontend/dist/
RUN cargo build --locked --release --bin adpath

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime
LABEL org.opencontainers.image.title="ADPath" org.opencontainers.image.licenses="MIT"
RUN groupadd --gid 10001 adpath \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/adpath --no-create-home adpath \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/adpath
COPY --from=backend /build/target/release/adpath /usr/local/bin/adpath
ENV ADPATH_DATABASE=/var/lib/adpath/workspace.sqlite
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/adpath"]
CMD ["serve"]

FROM runtime AS enterprise-reporting
COPY --from=frontend /usr/local/bin/node /usr/local/bin/node

FROM runtime AS standalone
