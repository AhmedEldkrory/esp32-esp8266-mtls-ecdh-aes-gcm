#!/usr/bin/env python3
"""Mutual-TLS TCP relay for the ESP32 and ESP8266 demo."""

import socket
import ssl
import threading

HOST = "0.0.0.0"
PORT = 8080
SERVER_CERT = "server_credentials/server.crt"
SERVER_KEY = "server_credentials/server.key"
CA_CERT = "server_credentials/ca.crt"

clients = {}
lock = threading.Lock()


def read_line(conn, limit=128):
    data = bytearray()
    while len(data) < limit:
        byte = conn.recv(1)
        if not byte:
            return None
        if byte == b"\n":
            return data.decode("ascii", errors="strict").strip()
        data.extend(byte)
    raise ValueError("device identifier is too long")


def cert_device_name(conn):
    cert = conn.getpeercert()
    names = [value for kind, value in cert.get("subjectAltName", ()) if kind == "URI"]
    common_names = [value for rdn in cert.get("subject", ()) for key, value in rdn if key == "commonName"]
    expected = {"ESP32": "urn:esp-usb:ESP32", "ESP8266": "urn:esp-usb:ESP8266"}
    for device, uri in expected.items():
        if uri in names and device in common_names:
            return device
    return None


def handle_client(conn, addr):
    device_name = None
    try:
        device_name = cert_device_name(conn)
        claimed_name = read_line(conn)
        if device_name not in ("ESP32", "ESP8266") or claimed_name != device_name:
            print(f"[!] Rejected client identity from {addr}")
            return

        with lock:
            old_conn = clients.get(device_name)
            clients[device_name] = conn
        if old_conn and old_conn is not conn:
            try:
                old_conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            old_conn.close()

        print(f"[+] {device_name} authenticated with its certificate from {addr}")
        log_buffer = bytearray()
        while True:
            data = conn.recv(1024)
            if not data:
                break
            target = "ESP8266" if device_name == "ESP32" else "ESP32"
            with lock:
                target_conn = clients.get(target)
            if target_conn:
                try:
                    target_conn.sendall(data)
                    log_buffer.extend(data)
                    while b"\n" in log_buffer:
                        raw_line, _, remainder = log_buffer.partition(b"\n")
                        log_buffer = bytearray(remainder)
                        fields = raw_line.decode("ascii", errors="replace").strip().split("|")
                        if (len(fields) == 7 and fields[0] == "ENC1" and
                                fields[1] == device_name and fields[2] == target):
                            print(f"[CIPHERTEXT] {fields[1]} -> {fields[2]} "
                                  f"seq={fields[3]} nonce={fields[4]} "
                                  f"ciphertext={fields[5]} tag={fields[6]}")
                        else:
                            print(f"[ROUTE] {device_name} -> {target}: rejected malformed encrypted frame")
                except (OSError, ssl.SSLError):
                    print(f"[!] Could not forward from {device_name} to {target}")
            else:
                print(f"[-] {target} is offline; discarded {len(data)} bytes")
    except (OSError, ssl.SSLError, UnicodeError, ValueError) as error:
        print(f"[!] {device_name or addr}: {error}")
    finally:
        with lock:
            if device_name and clients.get(device_name) is conn:
                del clients[device_name]
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()
        print(f"[-] {device_name or addr} disconnected")


def handle_tls_client(raw_conn, addr, context):
    try:
        # Do not let one slow TLS handshake block accept() for the other board.
        raw_conn.settimeout(20)
        tls_conn = context.wrap_socket(raw_conn, server_side=True)
        tls_conn.settimeout(None)
    except (OSError, ssl.SSLError) as error:
        print(f"[!] TLS client rejected from {addr}: {error}")
        raw_conn.close()
        return
    handle_client(tls_conn, addr)


def main():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(SERVER_CERT, SERVER_KEY)
    context.load_verify_locations(cafile=CA_CERT)
    context.verify_mode = ssl.CERT_REQUIRED

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"[*] Mutual-TLS relay listening on {HOST}:{PORT}")
    try:
        while True:
            raw_conn, addr = server.accept()
            threading.Thread(
                target=handle_tls_client,
                args=(raw_conn, addr, context),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        print("\n[*] Relay stopped")
    finally:
        server.close()


if __name__ == "__main__":
    main()
