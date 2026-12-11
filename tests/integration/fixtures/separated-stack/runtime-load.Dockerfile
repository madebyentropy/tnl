FROM docker.io/library/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c
RUN apt-get update && apt-get install -y --no-install-recommends haproxy iptables iproute2 && rm -rf /var/lib/apt/lists/*
# fail the fixture build if tc cannot reproduce the declared network seed.
RUN tc qdisc add dev lo root netem help 2>&1 | grep -q seed
