#!/usr/bin/env bash
# Regenerate the test-fixture binaries from sample.c.
# The compiled binaries are committed to the repo so `pytest` works
# without a C toolchain; re-run this only if you change sample.c.
set -euo pipefail
cd "$(dirname "$0")"

gcc -o sample_pie_canary sample.c -fstack-protector-all -pie -fPIE -Wl,-z,relro,-z,now
gcc -o sample_noprotect sample.c -fno-stack-protector -no-pie -z execstack -Wl,-z,norelro
echo "built sample_pie_canary and sample_noprotect"
