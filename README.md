# Mutual TLS and ECDH-Derived AES-256-GCM Messaging for ESP32-ESP8266

A lab prototype for messaging between ESP32 and ESP8266 boards through a Python relay. Mutual TLS authenticates each board to the relay; the boards encrypt application messages separately so the relay forwards ciphertext without seeing plaintext.

## Architecture

- TCP over Wi-Fi; the relay listens on port 8080.
- Mutual TLS uses server and client certificates, with the relay checking device identity.
- P-256 ECDH and HKDF-SHA-256 derive directional keys for AES-256-GCM messages.
- The relay routes encrypted frames between authenticated device connections.
- Application keys are provisioned in firmware for this demonstration. This is not a production key-management design.

## Hardware and software

The system uses one ESP32 board, one ESP8266 board, a Wi-Fi access point, and a computer running the Python relay. Each board connects over Wi-Fi and uses USB for power, serial I/O, and uploads. No TX/RX wiring between boards is required.

Requirements: Python 3, OpenSSL, arduino-cli, the ESP32 and ESP8266 Arduino cores, and Rhys Weatherley’s Crypto Arduino library (version 0.4.0 was used).

## Configuration

Copy `network_config.h.example` to `ESP32_Relay/network_config.h` and `ESP8266_Relay/network_config.h`. Set your own Wi-Fi name, password, and relay host. Keep these local files out of Git.

Generate fresh local certificates and firmware headers using a hostname or IP the boards can reach:

```sh
python3 scripts/provision_demo.py --relay-host 192.0.2.10
cp network_config.h.example ESP32_Relay/network_config.h
cp network_config.h.example ESP8266_Relay/network_config.h
```

The script creates local certificates and generated headers. Never commit private keys, certificates with private keys, Wi-Fi credentials, or generated credential headers.

## Run and upload

Start the relay with `./start_server.sh`; use `./start_server_readable.sh` for ciphertext logging. After provisioning, connect both boards and run `./upload_all.sh`. The defaults are `esp8266:esp8266:nodemcuv2` and `esp32:esp32:esp32`; set `ESP8266_FQBN` and `ESP32_FQBN` to match other board models. `capture_tls.sh` captures TCP port 8080 using sudo tcpdump.

## Technical report

See [Project_Final_Report.pdf](Project_Final_Report.pdf) for the technical background, architecture, implementation details, evidence, and evaluation limitations.

## Contributors

- [Ahmed Abdelaziz Eldkrory](https://www.linkedin.com/in/ahmed-eldkrory/) — maintainer and repository owner.
- [Merna Mohammed Ellithy](https://www.linkedin.com/in/merna-mohammed/) — contributor.

## Validation and limitations

Both firmware sketches compile with ESP8266 core 3.1.2 and ESP32 core 3.3.12, using Crypto 0.4.0 and fresh local credentials. Python and shell syntax checks pass. Physical two-board communication, NTP availability, and relay operation have not been tested.

The relay is an in-memory forwarder without durable queues or a revocation service. The application layer has no forward secrecy or persistent replay state across reboots. Treat relay logs as sensitive operational data.

## License

No license is included. Choose one only after confirming the project’s ownership and reuse terms.
