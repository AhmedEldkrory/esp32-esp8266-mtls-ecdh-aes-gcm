#!/usr/bin/env bash
set -euo pipefail

PORT="${1:-8080}"
echo "Capturing TLS packets on TCP port $PORT. Stop with Ctrl+C."
echo "TLS application records after the handshake contain ciphertext."
sudo tcpdump -i any -nn -s0 -X "tcp port $PORT"
