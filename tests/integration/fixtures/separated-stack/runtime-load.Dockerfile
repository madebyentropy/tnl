FROM docker.io/library/golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
RUN apt-get update && apt-get install -y --no-install-recommends haproxy iptables iproute2 && rm -rf /var/lib/apt/lists/*
