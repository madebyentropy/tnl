FROM docker.io/library/golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS base
RUN apt-get update && apt-get install -y --no-install-recommends nftables conntrack iproute2 util-linux && rm -rf /var/lib/apt/lists/*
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
