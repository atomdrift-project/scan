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
or `podman login`, then replace `scan` with `scanz`.

```bash
echo "$SCAN_TOKEN" | docker login oci.atomdrift.org -u atomdrift --password-stdin
```

</details>

## Scan the current directory

Mount the directory read-only.

```bash
docker run --rm -v "$PWD:/scan:ro" oci.atomdrift.org/scan /scan
```

For an **offline scan**, add `--network=none` before the image and `--offline`
after it.

<details>
<summary>Hardened / Rootless Podman</summary>

To scan private files owned by your user with a read-only container filesystem:

```bash
docker run --rm --read-only --user "$(id -u):$(id -g)" \
  --tmpfs /tmp --tmpfs /var/cache/atomdrift \
  -v "$PWD:/scan:ro" \
  oci.atomdrift.org/scan --no-update /scan
```

With rootless Podman, replace `--user "$(id -u):$(id -g)"` with
`--userns=keep-id`. On SELinux hosts, use `:ro,Z` for read-only mounts and `:Z`
for writable cache mounts.

</details>

## Run a local server

Publish the [Server API](SERVER_API.md) on localhost.

```bash
docker run -d -p 127.0.0.1:49999:49999 oci.atomdrift.org/scan serve
```

Once `/healthz` returns `200`, try a package scan.

```bash
curl -fsS http://127.0.0.1:49999/healthz
curl -fsS -d '' 'http://127.0.0.1:49999/v1/analyze?purl=pkg:npm/left-pad@1.3.0'
```

<details>
<summary>Bearer token, persistent cache, and read-only rootfs</summary>

Create a token once:

```bash
mkdir -p ~/.tok ~/.cache/atomscan
(umask 077 && openssl rand -hex 32 > ~/.tok/scan)
```

```bash
docker run -d --name atomscan --restart unless-stopped \
  --read-only --user "$(id -u):$(id -g)" --tmpfs /tmp:size=1g \
  -v "$HOME/.cache/atomscan:/var/cache/atomdrift" \
  -v "$HOME/.tok/scan:/etc/atomscan/token:ro" \
  -p 127.0.0.1:49999:49999 \
  oci.atomdrift.org/scan serve --no-update --token-file=/etc/atomscan/token
```

Send the token on API requests:

```bash
curl -fsS -H "Authorization: Bearer $(cat ~/.tok/scan)" \
  -d '' 'http://127.0.0.1:49999/v1/analyze?purl=pkg:npm/left-pad@1.3.0'
```

With `--no-update`, pull a fresh image and recreate the container to pick up
[new rules](FAQ.md#how-often-do-the-rules-update).

</details>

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
