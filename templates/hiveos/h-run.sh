#!/usr/bin/env bash
source h-manifest.conf
source "$CUSTOM_CONFIG_FILENAME"
mkdir -p "$(dirname "$CUSTOM_LOG_BASENAME")"
exec ./kind-mine-cuda --pool "$POOL" --addr "$ADDR" $EXTRA 2>&1 | tee -a "${CUSTOM_LOG_BASENAME}.log"
