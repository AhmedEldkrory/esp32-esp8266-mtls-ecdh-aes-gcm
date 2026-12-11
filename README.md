# Secure ESP Relay

An ESP32 and an ESP8266 exchange text messages through a small Python relay. The boards connect over Wi-Fi and authenticate the relay with mutual TLS. They encrypt message contents separately, so the relay forwards ciphertext.

## How it works

- Each board connects to the relay on TCP port 8080 using a device certificate.
- The boards use P-256 ECDH and HKDF-SHA-256 to derive directional AES-256-GCM keys.
- The relay routes encrypted frames between the boards. It can see connection details and traffic size, but not the message text.

This is a lab prototype. Application keys are provisioned in firmware, and the relay keeps connections in memory.

## Hardware

- ESP32 development board
- ESP8266 development board
- Wi-Fi access point
- Computer to run the relay and upload firmware

Both boards use Wi-Fi to communicate. Connect each to the computer by USB for power, serial input, and firmware upload. No TX/RX connection between boards is used.

## Requirements

Python 3, OpenSSL, arduino-cli, the ESP32 and ESP8266 Arduino cores, and the Crypto Arduino library. The project was built with Crypto 0.4.0.

## Setup

Copy network_config.h.example to ESP32_Relay/network_config.h and ESP8266_Relay/network_config.h. Set your Wi-Fi name, password, and the relay address. These local files are ignored by Git.

Generate fresh local certificates and firmware headers. Use the hostname or IP address that the boards will use to reach the relay.

~~~sh
python3 scripts/provision_demo.py --relay-host 192.0.2.10
cp network_config.h.example ESP32_Relay/network_config.h
cp network_config.h.example ESP8266_Relay/network_config.h
~~~

The provisioning script creates certificates and private keys locally. Do not commit those files or the generated device credential headers.

## Run

Start the relay:

~~~sh
./start_server.sh
~~~

Connect both boards to Wi-Fi, then build and upload them:

~~~sh
./upload_all.sh
~~~

The default board IDs are esp8266:esp8266:nodemcuv2 and esp32:esp32:esp32. Set ESP8266_FQBN or ESP32_FQBN to use different boards. The readable relay logger is available with start_server_readable.sh.

## Project files

- ESP32_Relay and ESP8266_Relay contain the board sketches and crypto helper.
- server.py runs the relay; server_readable.py logs routed ciphertext.
- scripts/provision_demo.py creates local test credentials.
- Project_Final_Report.pdf contains the project report.
- SECURITY.md explains how to handle security issues.

## Team

- [Ahmed Abdelaziz Eldkrory](https://www.linkedin.com/in/ahmed-eldkrory/)
- [Merna Mohammed Ellithy](https://www.linkedin.com/in/merna-mohammed/)

## Test status

The project has been tested on the ESP32 and ESP8266 boards. The relay, mutual-TLS connections, and encrypted message exchange are working.

## License

See [LICENSE](LICENSE).


## Demo

[Download the demo video (PoC.mp4)](https://github.com/AhmedEldkrory/esp32-esp8266-mtls-ecdh-aes-gcm/releases/download/demo-video/PoC.mp4)
