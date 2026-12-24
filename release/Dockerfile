# Builds a `mesh` for Linux that needs nothing from the system: OpenSSL and musl, the C library of Alpine, are linked in.
# ARCH (arm64 or amd64) is what `mesh` will run on. Only the C library comes from that system. Everything is compiled on
# the processor of this machine: emulated, OpenSSL takes many minutes, and Rosetta cannot load `blood` ("bss_size overflow").
ARG ARCH
FROM --platform=linux/$ARCH alpine:3.23 AS musl
RUN apk add --no-cache musl-dev linux-headers gcc
# `blood` finds them here. libgcc and the crt files of GCC start a static program and hold helpers that clang calls.
RUN d=/musl/usr/lib/$(uname -m)-linux-musl; g=$(dirname "$(gcc -print-libgcc-file-name)"); mkdir -p $d && \
  cp /usr/lib/*.o /usr/lib/*.a "$g"/crt*.o "$g"/libgcc.a "$g"/libgcc_eh.a $d/ && cp -r /usr/include /musl/usr/ && uname -m > /musl/cpu

FROM alpine:3.23 AS libraries
RUN apk add --no-cache clang21 llvm21 perl make curl
COPY --from=musl /musl /musl
ARG OPENSSL=3.5.10
RUN set -e; cd /tmp; u=https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL/openssl-$OPENSSL.tar.gz; \
  curl -fsSLO $u; curl -fsSLO $u.sha256; echo "$(grep -oE '[0-9a-f]{64}' openssl-$OPENSSL.tar.gz.sha256)  openssl-$OPENSSL.tar.gz" | sha256sum -c -; \
  tar xzf openssl-$OPENSSL.tar.gz; cd openssl-$OPENSSL; cpu=$(cat /musl/cpu); \
  CC="clang-21 --target=$cpu-alpine-linux-musl --sysroot=/musl" AR=llvm21-ar RANLIB=llvm21-ranlib ./Configure "linux-$cpu" \
    no-shared no-tests no-docs no-apps no-dso no-engine no-legacy --prefix=/usr --libdir="lib/$cpu-linux-musl" >/dev/null; \
  make -s -j"$(nproc)" build_libs >/dev/null; make -s install_dev DESTDIR=/musl >/dev/null; rm -rf /tmp/openssl*

# `blood` itself needs glibc.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl clang lld binutils && rm -rf /var/lib/apt/lists/*
ARG BLOOD=0.0.19
RUN set -e; arch=$(uname -m | sed 's/aarch64/arm64/'); f=blood-$BLOOD-linux-$arch.tar.gz; u=https://github.com/anomalyco/blood/releases/download/v$BLOOD; \
  cd /tmp; curl -fsSLO $u/$f; curl -fsSLO $u/SHA256SUMS.txt; grep " \*\?$f\$" SHA256SUMS.txt | sha256sum -c -; mkdir -p /opt/blood; tar xzf $f -C /opt/blood; rm $f
COPY --from=libraries /musl /musl
# `blood` compiles C with the headers of this system. For musl, clang must take the headers and crt files of musl.
RUN for a in aarch64 x86_64; do printf '%s\n' -nostdlibinc '-isystem /musl/usr/include' "-B/musl/usr/lib/$a-linux-musl" "-L/musl/usr/lib/$a-linux-musl" > "$(dirname "$(readlink -f /usr/bin/clang)")/$a-unknown-linux-musl.cfg"; done
ENV PATH=/opt/blood:$PATH BLOOD_MUSL_SYSROOT=/musl
