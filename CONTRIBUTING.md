# Contributing

This is a team project. Use your own GitHub account and commit identity for your work.

## Before submitting a change

- Keep changes focused and describe what changed.
- Do not include local Wi-Fi settings, generated credentials, private keys, logs, or packet captures.
- Run the checks that apply to your change.
- Open a pull request so the team can review it.

For Python changes:

~~~sh
python3 -m py_compile server.py server_readable.py scripts/provision_demo.py
~~~

For shell changes:

~~~sh
bash -n capture_tls.sh start_server.sh start_server_readable.sh upload_all.sh
~~~

For firmware changes, compile both board targets with the documented Arduino cores and Crypto library. Hardware upload and testing should be arranged separately.

Do not commit private keys, certificates containing private keys, Wi-Fi credentials, or generated credential headers. See SECURITY.md for security issue handling.
