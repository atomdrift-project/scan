# Docker and Podman

Atomdrift Scan images bundle the rules and models, so you can scan offline
on amd64 or arm64.

| Feed | Image | Image refresh | Login |
| --- | --- | --- | --- |
| Open source | `oci.atomdrift.org/scan:latest` | Daily | None |
| Zero-Day | `oci.atomdrift.org/scanz:latest` | Every 15 minutes | [Atomdrift token](https://console.atomdrift.com/) |

<details>
<summary>Use the Zero-Day feed</summary>

Set `SCAN_TOKEN` to your Atomdrift token. Log in once with `docker login`
or `podman login`, then replace `scan:latest` with `scanz:latest`.

```bash
echo "$SCAN_TOKEN" | docker login oci.atomdrift.org -u atomdrift --password-stdin
```

</details>

## Scan the current directory

Mount the directory read-only. Run as your own user so the scanner can
read the same files you can.

```bash
docker run --rm --read-only --user "$(id -u):$(id -g)" \
  --tmpfs /tmp --tmpfs /var/cache/atomdrift \
  -v "$PWD:/scan:ro" \
  oci.atomdrift.org/scan:latest --no-update /scan
```

For an **offline scan**, add `--network=none` before the image and replace
`--no-update` with `--offline`.

<details>
<summary>Rootless Podman</summary>

```bash
podman run --rm --read-only --userns=keep-id \
  --tmpfs /tmp --tmpfs /var/cache/atomdrift \
  -v "$PWD:/scan:ro" \
  oci.atomdrift.org/scan:latest --no-update /scan
```

For the server below, use `podman run` and replace the `--user` option and
its value with `--userns=keep-id`. On SELinux hosts, use `:ro,Z` for read-only
mounts and `:Z` for the server cache.

</details>

## Run a local server

The [Server API](SERVER_API.md) reads its token at startup. Create it once.

```bash
mkdir -p ~/.tok ~/.cache/atomscan
(umask 077 && openssl rand -hex 32 > ~/.tok/scan)
```

Publish the port on localhost and keep the cache across restarts.

```bash
docker run -d --name atomscan --restart unless-stopped \
  --read-only --user "$(id -u):$(id -g)" --tmpfs /tmp:size=1g \
  -v "$HOME/.cache/atomscan:/var/cache/atomdrift" \
  -v "$HOME/.tok/scan:/etc/atomscan/token:ro" \
  -p 127.0.0.1:49999:49999 \
  oci.atomdrift.org/scan:latest serve --no-update \
  --bind=0.0.0.0:49999 \
  --allow-cidr=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 \
  --token-file=/etc/atomscan/token
```

Once `/healthz` returns `200`, try a package scan.

```bash
curl -fsS http://127.0.0.1:49999/healthz

curl -fsS -H "Authorization: Bearer $(cat ~/.tok/scan)" \
  -d '' 'http://127.0.0.1:49999/v1/analyze?purl=pkg:npm/left-pad@1.3.0'
```

To pick up [new rules](FAQ.md#how-often-do-the-rules-update), pull a fresh
image and recreate the container.

For hosted deployments, see [Kubernetes](kubernetes.md) or [Cloud Run](cloud-run.md).

## Build your own image

Install [Melange](https://github.com/chainguard-dev/melange) and
[apko](https://github.com/chainguard-dev/apko), plus Docker or Lima on macOS.
Run one of these commands from the repository root.

```bash
make oci-local  # Host image and offline smoke test
make oci-oss    # Open source for amd64 and arm64
make oci        # Both feeds if SCAN_TOKEN is set
```

Builds package the verified release binary on [Wolfi](https://github.com/wolfi-dev)
and write archives to `out/oci/`. Set `OCI_FROM_SOURCE=1` to build from your checkout.
