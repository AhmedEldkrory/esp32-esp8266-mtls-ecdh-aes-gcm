#!/usr/bin/env python3
"""Human-readable logger for the mutual-TLS ESP32/ESP8266 relay."""

import socket
import ssl
import threading
import textwrap

HOST = "0.0.0.0"
PORT = 8080
SERVER_CERT = "server_credentials/server.crt"
SERVER_KEY = "server_credentials/server.key"
CA_CERT = "server_credentials/ca.crt"

clients = {}
client_ips = {}
lock = threading.Lock()


def read_device_name(conn):
    data = bytearray()
    while len(data) < 128:
        byte = conn.recv(1)
        if not byte:
            return None
        if byte == b"\n":
            return data.decode("ascii", errors="strict").strip()
        data.extend(byte)
    raise ValueError("device name is too long")


def certificate_device(conn):
    cert = conn.getpeercert()
    uris = {value for kind, value in cert.get("subjectAltName", ()) if kind == "URI"}
    common_names = {
        value for rdn in cert.get("subject", ())
        for key, value in rdn if key == "commonName"
    }
    for device in ("ESP32", "ESP8266"):
        if f"urn:esp-usb:{device}" in uris and device in common_names:
            return device
    return None


def print_message(sender, receiver, sender_ip, receiver_ip, server_ip, fields):
    print("\n" + "=" * 68)
    print("MESSAGE FORWARDED (application data is encrypted)")
    print(f"  From / sender : {sender} — {sender_ip}")
    print(f"  To / receiver : {receiver} — {receiver_ip or 'not connected'}")
    print(f"  Relay server  : {server_ip}:{PORT}")
    print("  Request       : forward one encrypted message over mutual TLS")
    print(f"  Sequence      : {fields[3]}")
    ciphertext = fields[5]
    print(f"  Ciphertext    : {len(ciphertext) // 2} bytes (hex)")
    for chunk in textwrap.wrap(ciphertext, width=64):
        print(f"                  {chunk}")
    print(f"  Nonce         : {fields[4]}")
    print(f"  Auth tag      : {fields[6]}")
    print("  Plain message : hidden from the relay; view it on the sender/receiver Serial Monitor")
    print("=" * 68, flush=True)


def handle_client(conn, addr):
    device = None
    try:
        device = certificate_device(conn)
        claimed = read_device_name(conn)
        if device not in ("ESP32", "ESP8266") or claimed != device:
            print(f"[REJECTED] Certificate/name mismatch from {addr[0]}", flush=True)
            return

        server_ip = conn.getsockname()[0]
        peer_ip = addr[0]
        with lock:
            old = clients.get(device)
            clients[device] = conn
            client_ips[device] = peer_ip
        if old and old is not conn:
            try:
                old.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            old.close()

        print("\n[DEVICE CONNECTED]")
        print(f"  Device certificate : verified ({device})")
        print(f"  Device IP          : {peer_ip} ({device})")
        print(f"  Relay server IP    : {server_ip}:{PORT}", flush=True)

        pending = bytearray()
        while True:
            data = conn.recv(1024)
            if not data:
                break
            receiver = "ESP8266" if device == "ESP32" else "ESP32"
            with lock:
                target_conn = clients.get(receiver)
                receiver_ip = client_ips.get(receiver)
            if not target_conn:
                print(f"[NOT FORWARDED] {device} ({peer_ip}) -> {receiver}: receiver is offline", flush=True)
                continue
            try:
                target_conn.sendall(data)
            except (OSError, ssl.SSLError):
                print(f"[FORWARD ERROR] {device} ({peer_ip}) -> {receiver} ({receiver_ip})", flush=True)
                continue

            pending.extend(data)
            while b"\n" in pending:
                raw, _, remainder = pending.partition(b"\n")
                pending = bytearray(remainder)
                fields = raw.decode("ascii", errors="replace").strip().split("|")
                if (len(fields) == 7 and fields[0] == "ENC1" and
                        fields[1] == device and fields[2] == receiver):
                    print_message(device, receiver, peer_ip, receiver_ip, server_ip, fields)
                else:
                    print(f"[UNRECOGNIZED DATA] {peer_ip} -> {receiver_ip or 'offline'}; forwarded {len(raw)} bytes", flush=True)
    except (OSError, ssl.SSLError, UnicodeError, ValueError) as error:
        print(f"[CONNECTION ERROR] {device or addr[0]}: {error}", flush=True)
    finally:
        with lock:
            if device and clients.get(device) is conn:
                clients.pop(device, None)
                client_ips.pop(device, None)
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()
        print(f"[DEVICE DISCONNECTED] {device or addr[0]}", flush=True)


def handle_tls_client(raw, addr, context):
    try:
        # Do not let one slow TLS handshake block accept() for the other board.
        raw.settimeout(20)
        secure = context.wrap_socket(raw, server_side=True)
        secure.settimeout(None)
    except (OSError, ssl.SSLError) as error:
        print(f"[TLS REJECTED] {addr[0]}: {error}", flush=True)
        raw.close()
        return
    handle_client(secure, addr)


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
    print(f"Readable mTLS relay listening on {HOST}:{PORT}")
    print("Device IPs are learned from their authenticated TLS connections.")
    print("This view shows encrypted application ciphertext; plaintext stays on the devices.\n", flush=True)
    try:
        while True:
            raw, addr = server.accept()
            threading.Thread(
                target=handle_tls_client,
                args=(raw, addr, context),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        print("\nRelay stopped.")
    finally:
        server.close()


if __name__ == "__main__":
    main()
