# Self-Host Deployment Templates (`srx-gateway`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

## Files

* [Containerfile](Containerfile): Multi-stage `distroless` non-root container build for `srx-gateway`.
* [srx-gateway.service](srx-gateway.service): Hardened `systemd` unit with strict filesystem and privilege limits.
* [gateway.example.json](gateway.example.json): Example config with TLS termination, billing persistence, and canary probing.

## Security Rules

* Do not store raw secrets in `gateway.json`.
* Set mode `0600` on `signing.key`, tenant `.token` files, and `tls/privkey.pem` (owned by the service user).
* Set mode `0600` on `/etc/srx-gateway/env` and provide `SRX_GW_HMAC_SECRET` and upstream API key env vars there.
* Keep `/var/lib/srx-gateway` writable only by the service user for atomic `0600` billing snapshots.
* Replace both placeholder `0000...` SHA-256 digests before production start.

## Container Run

Build the image from the repository root:

```text
docker build -f deploy/Containerfile -t srx-gateway:local .
```

Mount read-only config, TLS files, and writable state directory:

```text
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 8787:8787 \
  -e SRX_GW_HMAC_SECRET -e SRX_GW_UPSTREAM_VETTED -e SRX_GW_UPSTREAM_STANDARD \
  -v /etc/srx-gateway:/etc/srx-gateway:ro \
  -v /var/lib/srx-gateway:/var/lib/srx-gateway:rw \
  srx-gateway:local
```

## `systemd` Run

1. Install the binary at `/usr/local/bin/srx-gateway`.
2. Create system user and group `srx-gateway`.
3. Mint tenant Bearer tokens with `srx-gateway tenant-keygen --out /etc/srx-gateway/tenant-a.token` and copy the printed `key_sha256` into `gateway.json`.
4. Copy `deploy/gateway.example.json` to `/etc/srx-gateway/gateway.json` and edit tenant hashes.
5. Generate `/etc/srx-gateway/signing.key` with `srx-gateway keygen --out /etc/srx-gateway/signing.key`.
6. Validate the config with `srx-gateway check --config /etc/srx-gateway/gateway.json`.
7. Copy `deploy/srx-gateway.service` to `/etc/systemd/system/srx-gateway.service`.
8. Run `systemctl enable --now srx-gateway`.
9. Reload tenant keys, model allowlists, and `model_prices` with zero downtime using `systemctl reload srx-gateway` (`SIGHUP`).
