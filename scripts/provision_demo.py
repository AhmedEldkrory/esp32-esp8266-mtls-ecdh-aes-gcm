#!/usr/bin/env python3
"""Generate fresh local demo certificates and Arduino credential headers."""

from __future__ import annotations

import argparse
import ipaddress
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "local_credentials"


def run(*args: str) -> None:
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)


def pem_text(path: Path) -> str:
    return path.read_text(encoding="ascii").strip()


def array(name: str, value: str) -> str:
    return f'static const char {name}[] PROGMEM = R"PEM({value})PEM";\n'


def make_key(path: Path) -> None:
    run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(path))
    path.chmod(0o600)


def issue_cert(name: str, key: Path, ca_cert: Path, ca_key: Path, extensions: str,
               days: int = 825) -> Path:
    csr = OUT / f"{name}.csr"
    cert = OUT / f"{name}.crt"
    ext = OUT / f"{name}.ext"
    run("openssl", "req", "-new", "-key", str(key), "-subj", f"/CN={name}", "-out", str(csr))
    ext.write_text(extensions, encoding="ascii")
    run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(cert), "-days", str(days), "-sha256", "-extfile", str(ext))
    csr.unlink(missing_ok=True)
    ext.unlink(missing_ok=True)
    return cert


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--relay-host", required=True,
                        help="IP address or DNS name boards use to reach the relay")
    args = parser.parse_args()
    if shutil.which("openssl") is None:
        raise SystemExit("OpenSSL is required")
    if OUT.exists() and any(OUT.iterdir()):
        raise SystemExit(f"Refusing to overwrite existing credentials in {OUT}; back them up and remove the directory first")
    server_key_path = ROOT / "server_credentials/server.key"
    if server_key_path.exists():
        raise SystemExit(f"Refusing to overwrite existing relay credentials in {server_key_path.parent}")
    OUT.mkdir(exist_ok=True)
    (ROOT / "server_credentials").mkdir(exist_ok=True)

    ca_key, ca_cert = OUT / "ca.key", OUT / "ca.crt"
    make_key(ca_key)
    run("openssl", "req", "-x509", "-new", "-key", str(ca_key), "-sha256", "-days", "3650",
        "-subj", "/CN=ESP Demo Root CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(ca_cert))

    device_certs: dict[str, Path] = {}
    for device in ("ESP32", "ESP8266"):
        key = OUT / f"{device}.key"
        make_key(key)
        device_certs[device] = issue_cert(
            device, key, ca_cert, ca_key,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage=clientAuth\nsubjectAltName=URI:urn:esp-usb:{device}\n")
        header = "#pragma once\n#include <Arduino.h>\n\n"
        header += array("CA_CERT_PEM", pem_text(ca_cert)) + "\n"
        header += array("DEVICE_CERT_PEM", pem_text(device_certs[device])) + "\n"
        header += array("DEVICE_PRIVATE_KEY_PEM", pem_text(key))
        target = ROOT / f"{device}_Relay/device_credentials.h"
        target.write_text(header, encoding="ascii")
        target.chmod(0o600)

    app_certs: dict[str, Path] = {}
    app_keys: dict[str, Path] = {}
    for device in ("ESP32", "ESP8266"):
        key = OUT / f"{device}_ecdh.key"
        make_key(key)
        app_keys[device] = key
        app_certs[device] = issue_cert(
            f"{device}-ECDH", key, ca_cert, ca_key,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"subjectAltName=URI:urn:esp-usb-ecdh:{device}\n")
    for device, peer in (("ESP32", "ESP8266"), ("ESP8266", "ESP32")):
        header = "#pragma once\n#include <Arduino.h>\n\n"
        header += array("ECDH_PRIVATE_KEY_PEM", pem_text(app_keys[device])) + "\n"
        header += array("PEER_ECDH_CERT_PEM", pem_text(app_certs[peer]))
        target = ROOT / f"{device}_Relay/app_credentials.h"
        target.write_text(header, encoding="ascii")
        target.chmod(0o600)

    server_key = OUT / "server.key"
    make_key(server_key)
    try:
        ipaddress.ip_address(args.relay_host)
        san = f"IP:{args.relay_host}"
    except ValueError:
        san = f"DNS:{args.relay_host}"
    server_cert = issue_cert(
        "relay-server", server_key, ca_cert, ca_key,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        f"extendedKeyUsage=serverAuth\nsubjectAltName={san}\n")
    server_dir = ROOT / "server_credentials"
    shutil.copy2(ca_cert, server_dir / "ca.crt")
    shutil.copy2(server_cert, server_dir / "server.crt")
    shutil.copy2(server_key, server_dir / "server.key")
    for p in server_dir.iterdir():
        if p.name.endswith(".key"):
            p.chmod(0o600)
    print("Generated a fresh local demo CA, device identities, ECDH identities, and relay certificate.")
    print("Private material and generated headers are ignored by Git; do not share them.")


if __name__ == "__main__":
    main()
