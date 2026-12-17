FROM docker.io/library/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS base
RUN apt-get update && apt-get install -y --no-install-recommends nftables conntrack iproute2 util-linux && rm -rf /var/lib/apt/lists/*
RUN tc qdisc add dev lo root netem help 2>&1 | grep -q seed
RUN useradd --uid 10001 --create-home lab
CMD ["sleep", "infinity"]

FROM base AS prepared
ARG SOURCE_ROOT
ARG TEST_BINARY
WORKDIR ${SOURCE_ROOT}
COPY . .
COPY --from=native /${TEST_BINARY} /usr/local/bin/daemon.test

FROM base AS compiled
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go test -race -c -o /usr/local/bin/daemon.test ./internal/daemon
