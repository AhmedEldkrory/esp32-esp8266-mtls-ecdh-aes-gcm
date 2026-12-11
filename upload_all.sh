#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
ESP8266_PORT="${1:-/dev/ttyUSB0}"
ESP32_PORT="${2:-/dev/ttyUSB1}"
ESP8266_FQBN="${ESP8266_FQBN:-esp8266:esp8266:nodemcuv2}"
ESP32_FQBN="${ESP32_FQBN:-esp32:esp32:esp32}"
BUILD_DIR="$ROOT/build"
mkdir -p "$BUILD_DIR/esp8266" "$BUILD_DIR/esp32"

echo "Building ESP8266 firmware..."
arduino-cli compile --fqbn "$ESP8266_FQBN" \
  --build-path "$BUILD_DIR/esp8266" "$ROOT/ESP8266_Relay"
echo "Uploading ESP8266 to $ESP8266_PORT..."
arduino-cli upload --fqbn "$ESP8266_FQBN" \
  --port "$ESP8266_PORT" --input-dir "$BUILD_DIR/esp8266"

echo "Building ESP32 firmware..."
arduino-cli compile --fqbn "$ESP32_FQBN" \
  --build-path "$BUILD_DIR/esp32" "$ROOT/ESP32_Relay"
echo "Uploading ESP32 to $ESP32_PORT..."
arduino-cli upload --fqbn "$ESP32_FQBN" \
  --port "$ESP32_PORT" --input-dir "$BUILD_DIR/esp32"

echo "Both firmware uploads completed."
