FROM docker.io/library/golang:1.27.4-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea
RUN apt-get update && apt-get install -y --no-install-recommends nftables conntrack iproute2 util-linux && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go test -race -c -o /usr/local/bin/daemon.test ./internal/daemon
RUN useradd --uid 10001 --create-home lab
CMD ["sleep", "infinity"]
