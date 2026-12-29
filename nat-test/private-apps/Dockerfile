FROM blood-mesh-build
RUN apt-get update && apt-get install -y --no-install-recommends \
    chromium dnsmasq-base libnss3-tools nodejs npm openssl python3 \
    && rm -rf /var/lib/apt/lists/* \
    && npm install --prefix /opt/probe --ignore-scripts --no-audit --no-fund @playwright/test@1.56.1
RUN install -d -m 700 -o 1000 -g 1000 /job /tmp/user
ENV NODE_PATH=/opt/probe/node_modules HOME=/tmp/user
