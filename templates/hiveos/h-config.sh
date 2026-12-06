#!/usr/bin/env bash
source h-manifest.conf
cat > "$CUSTOM_CONFIG_FILENAME" <<EOF
POOL="${CUSTOM_URL:-udp.kindeliapool.com:42010}"
ADDR="${CUSTOM_TEMPLATE}"
EXTRA="${CUSTOM_USER_CONFIG:---devices all --diff-hint 28}"
EOF
