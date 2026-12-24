#!/usr/bin/env bash
# A private network namespace may still share the system bus with PID 1.
set -euo pipefail
cd "$(dirname "$0")/.."
COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C src/native system.c system.h |
  docker run --rm -i --privileged --network none blood-mesh-build bash -ec '
    mkdir /check; cd /check; tar xf -
    cat > check.c <<CODE
#include "system.c"
int main(void) {
  find_programs();
  strcpy(dev, "mesh0");
  dns_off();
  return 0;
}
CODE
    clang -I. check.c -o check
    printf "#!/bin/sh\\necho called >> /calls\\n" > /usr/bin/resolvectl
    chmod +x /usr/bin/resolvectl
    ./check
    test "$(wc -l < /calls)" -eq 1
    unshare -n ./check
    if [ "$(wc -l < /calls)" -ne 1 ]; then echo "Foreign namespace invoked host resolver"; exit 1; fi
    echo "Only the original network namespace invoked the resolver"
  '