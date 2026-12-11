# Contributing

Thanks for helping improve Mutual TLS and ECDH-Derived AES-256-GCM Messaging for ESP32-ESP8266. Contributions should preserve the project's documented behavior and keep credentials out of Git.

## Before opening a pull request

1. Create a feature branch from `main`.
2. Make a focused change and describe the behavior or documentation it affects.
3. Run the relevant checks listed below and include the results in the pull request.
4. Review `git diff --check` and `git status` before committing. Do not include generated credentials, local network settings, logs, packet captures, or private screenshots.
5. Open a pull request and wait for review before merging.

Use your own GitHub account and Git author identity for your work. Do not amend or recreate another contributor's commits to change their attribution.

## Suggested contribution areas

The project work is divided by the contributors as follows:

- **Ahmed Eldkrory (maintainer):** ESP32 firmware and repository maintenance.
- **Merna Mohammed Ellithy (contributor):** ESP8266 firmware contribution and technical report.
- **Project supervisor:** technical review and any material the supervisor personally authors; submit it from the supervisor's own GitHub account. Any supervisor contribution should be submitted from the supervisor’s own GitHub account.

Shared relay, provisioning, and repository documentation should be submitted by the contributor who authored each change. New commits must reflect the account that actually performed the work.

Each person should commit only work they performed. The repository owner can review and merge each contributor’s work after it is submitted.

## Checks

For Python changes:

```sh
python3 -m py_compile server.py server_readable.py scripts/provision_demo.py
```

For shell scripts:

```sh
bash -n capture_tls.sh start_server.sh start_server_readable.sh upload_all.sh
```

For firmware changes, build both board targets with the documented Arduino cores and Crypto library. Do not upload to a board as part of a pull request check unless the hardware owner has arranged that test.

## Security-sensitive changes

Do not commit private keys, certificates containing private keys, Wi-Fi credentials, or generated credential headers. See [SECURITY.md](SECURITY.md) for handling and reporting guidance.
