# Mutual TLS and ECDH-Derived AES-256-GCM Messaging for ESP32-ESP8266

A prototype for relaying messages between an ESP32 and ESP8266 over mutual TLS, with a separate ECDH-derived AES-256-GCM application layer. The Python relay forwards application ciphertext; the firmware decrypts messages on the receiving board.

## How it works

```mermaid
flowchart LR
  A[ESP32 firmware] <-->|Wi-Fi and mutual TLS| R[Python TCP relay]
  R <-->|Wi-Fi and mutual TLS| B[ESP8266 firmware]
  A -. ECDH P-256 and HKDF-SHA-256 .- B
  A -->|AES-256-GCM ciphertext frame| R
  R -->|forwards ciphertext| B
```

Each board authenticates the relay and presents a device certificate. The relay requires a client certificate and checks that the certificate identity matches the board name sent after TLS setup. For application messages, the boards use static P-256 ECDH key material and derive directional AES-256-GCM keys with HKDF-SHA-256. Frames carry a direction, sequence number, nonce, ciphertext, and authentication tag. The relay routes frames between the two authenticated connections; it does not need the application plaintext.

This architecture is a demonstration, not a production key-management design: application ECDH keys are provisioned into firmware headers, and the relay is a simple in-memory forwarder without durable queues or a revocation service.

## Problem and objectives

Two small Wi-Fi boards need to exchange messages through a relay while limiting what that relay can read. This project demonstrates device authentication at the TLS layer and separate authenticated encryption for message content. Its goals are to show the message path end to end, make the relay's visibility explicit, and provide a repeatable local credential-provisioning workflow.

## Project team

- [Ahmed Abdelaziz Eldkrory](https://www.linkedin.com/in/ahmed-eldkrory/) — project maintainer and repository owner.
- [Merna Mohammed Ellithy](https://www.linkedin.com/in/merna-mohammed/) — contributor.

> **Release status: hardware validation pending.** This initial upload contains the ESP32 firmware and shared relay components. The ESP8266 firmware and technical report will be added in the other contributor’s own upload. Both sketches compile in the prepared candidate with the documented board cores and generated local credentials; physical two-board communication has not been tested.

## Components

- ESP32 Arduino firmware is included in this upload; ESP8266 firmware is added separately.
- Shared Arduino application crypto helper using HKDF-SHA-256 and AES-256-GCM.
- Python TLS relay and a readable ciphertext logging variant.
- Helper scripts for launching the relay, capturing traffic, and uploading firmware.

The board sketches use Wi-Fi and USB Serial Monitor for message input and output; there is no GPIO interconnect. Each board needs its own USB connection for power, serial access, and firmware upload. Connect both boards to the configured Wi-Fi network and allow TCP port 8080 from the boards to the relay host.

Exact board revisions and physical cable placement were not established in the supplied evidence. The working message path is network-based; do not add TX/RX wiring between boards for this design.

## Hardware

| Component | Role |
| --- | --- |
| ESP32 development board | TLS client and application-crypto endpoint |
| ESP8266 development board | TLS client and application-crypto endpoint |
| Wi-Fi access point | IP connectivity for both boards and relay host |
| Computer | Runs the Python relay and provides USB serial/upload access |

Exact board revisions and physical cable placement were not established. The message path is network-based; no TX/RX wiring between boards is required.

## Communication and security

- **Transport:** TCP over Wi-Fi, with the relay listening on port `8080`.
- **Device-to-relay security:** TLS with server and client certificates (mutual TLS); the Python relay requires a client certificate and checks its device identity.
- **Application payload:** P-256 ECDH shared secret, HKDF-SHA-256 directional key derivation, and AES-256-GCM authenticated encryption. The receiver checks frame direction, sequence, and authentication tag.
- **Relay visibility:** The relay can see connection identities, addresses, timing, sizes, and ciphertext metadata. Application plaintext is displayed at the endpoints.

Application keys are static in the provisioned firmware for this lab demonstration. The project does not provide app-level forward secrecy, a revocation service, or persistent replay state across reboots.

## Repository layout

```text
ESP32_Relay/       ESP32 sketch and shared crypto helper
server.py          Compact mutual-TLS relay
server_readable.py Relay with readable routing and ciphertext logs
network_config.h.example  Safe local network configuration template
scripts/           Local demo credential provisioning
CONTRIBUTING.md    Contribution and review workflow
```

## Requirements

- ESP8266 and ESP32 Arduino cores matching the versions selected for your boards.
- Rhys Weatherley's `Crypto` Arduino library (the source project used version 0.4.0).
- Python 3.
- OpenSSL and `arduino-cli` for provisioning/build workflows.

## Configuration

Copy `network_config.h.example` into `ESP32_Relay/network_config.h` and set your own Wi-Fi name, password, and relay host. Keep this local file out of Git.

The firmware includes generated `device_credentials.h` and `app_credentials.h` files. Generate fresh local credentials and headers with:

```sh
python3 scripts/provision_demo.py --relay-host 192.0.2.10
cp network_config.h.example ESP32_Relay/network_config.h
```

Use the exact relay hostname or IP that the boards will connect to when running the provisioning command. The generated server certificate is valid for that name, so use the same value in each board’s local `network_config.h` file. Replace the example Wi-Fi name and password with values for your own test network. The source workspace's private keys were deliberately excluded; generate new credentials for your deployment and never copy the originals into a public repository.

The provisioning script creates the relay certificate, private key, and CA certificate under `server_credentials/`, with a subject alternative name matching `--relay-host`. Never commit the private CA, server, or device keys.

## Running

After provisioning credentials and setting local network configuration, use two terminals. Start the relay in the first:

```sh
./start_server.sh
```

Then compile and upload the boards in the second:

```sh
./upload_all.sh
```

The upload script defaults to `esp8266:esp8266:nodemcuv2` and `esp32:esp32:esp32`. Confirm these Arduino board identifiers match your boards. Override them for a different model, and pass serial ports in ESP8266-then-ESP32 order:

```sh
ESP8266_FQBN=esp8266:esp8266:generic ESP32_FQBN=esp32:esp32:esp32 \
  ./upload_all.sh /dev/ttyUSB0 /dev/ttyUSB1
```

`upload_all.sh` compiles and then uploads each board, so connect the boards to the listed ports before running it. For the readable logger, start `./start_server_readable.sh` instead of `./start_server.sh`. `capture_tls.sh` uses `sudo tcpdump` to capture traffic on TCP port 8080.

## Contributors

- [Ahmed Abdelaziz Eldkrory](https://www.linkedin.com/in/ahmed-eldkrory/) — project maintainer and repository owner.
- [Merna Mohammed Ellithy](https://www.linkedin.com/in/merna-mohammed/) — contributor. New work should be credited through her own commits and reviewed pull requests.

Contribution areas are listed in [CONTRIBUTING.md](CONTRIBUTING.md). New work should be credited through each contributor's own commits and reviewed pull requests.

## Security notes

- This project is a lab prototype, not a production messaging system.
- Mutual TLS authenticates board connections to the relay; the application layer is intended to keep plaintext off the relay.
- The readable relay logs peer network addresses and message ciphertext metadata. Treat those logs as sensitive operational data.
- Use unique test credentials and rotate any credentials that may have been shared outside your private lab.
- The `.gitignore` excludes generated credentials, private keys, local network config, build output, and local IDE/OS files. Review staged files before any publication; `.gitignore` does not remove already tracked files.

## Verification status

Both firmware sketches compile with ESP8266 core 3.1.2 and ESP32 core 3.3.12, using Crypto library 0.4.0 and fresh local demo credentials. Python and shell syntax checks pass. Hardware behavior, NTP availability, and relay operation between physical boards have not been tested.

## Future improvements

- Define authenticated ephemeral key agreement and application session/rekey handling.
- Make anti-replay state safe across device resets.
- Add delivery acknowledgments, bounded retries, and an explicit offline-peer policy.
- Document certificate rotation and revocation, and evaluate device-backed key protection.
- Automate positive and negative integration checks and record hardware-specific validation.

## License

No license is included. Choose and add a license only after confirming the source ownership and intended reuse terms.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the review workflow and proposed contributor work areas.
