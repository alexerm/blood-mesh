# Builds `mesh` for Linux and carries the tools the NAT test needs.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl clang libclang-rt-dev lld libssl-dev iproute2 iptables iputils-ping iperf3 procps && rm -rf /var/lib/apt/lists/*
ARG BLOOD=0.0.19
RUN set -e; arch=$(uname -m | sed 's/aarch64/arm64/'); f=blood-$BLOOD-linux-$arch.tar.gz; u=https://github.com/anomalyco/blood/releases/download/v$BLOOD; \
  cd /tmp; curl -fsSLO $u/$f; curl -fsSLO $u/SHA256SUMS.txt; grep " \*\?$f\$" SHA256SUMS.txt | sha256sum -c -; mkdir -p /opt/blood; tar xzf $f -C /opt/blood; rm $f; find /opt/blood -maxdepth 3 | head -20
ENV PATH=/opt/blood:$PATH
COPY own /usr/local/bin/own
