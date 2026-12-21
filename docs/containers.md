# Containers: Docker, Podman, Kubernetes, and Cloud Run

Atomdrift Scan is designed to be a self-contained binary, so Docker is overkill
for most Linux installs. Where containers earn their keep is production rollouts
— especially in server mode (`atomscan serve`), where you want pinned versions,
immutable rules, and zero-downtime upgrades.

Official multi-arch (`amd64`, `arm64`) images live at `oci.atomdrift.org`,
built from the latest release on [Wolfi](https://github.com/wolfi-dev) (what
Chainguard Images are based on). Each image bundles the stripped `atomscan`
binary, its unpackers (`7z`, `upx`, `innoextract`), and pre-baked rules, models,
bloom filters, and NSRL allowlist — no shell, no package manager, and non-root
(`uid/gid 65532`).

| Feed | Image | Updated | Auth |
| --- | --- | --- | --- |
| **Open-source** | `oci.atomdrift.org/scan:latest` | Daily | None |
| **Zero-Day** | `oci.atomdrift.org/scanz:latest` | Every 15 minutes | `SCAN_TOKEN` |

Every example below runs the free `scan` image with no login. To run the
Zero-Day feed, expand the Zero-Day block in that section and swap `scan` for
`scanz`. Because rules sit in their own OCI layer, 15-minute updates only pull
that small changed layer.

## Docker and Podman

<details>
<summary>Using the Zero-Day feed (<code>oci.atomdrift.org/scanz</code>)?</summary>

Log in once with your Atomdrift token (`SCAN_TOKEN`), then swap `scan` for
`scanz` in any command below (replace `docker` with `podman` for Podman):

```bash
echo "$SCAN_TOKEN" | docker login oci.atomdrift.org -u atomdrift --password-stdin
```

</details>

### One-shot scans

Mount a directory read-only and scan it:

```bash
# Docker
docker run --rm --read-only \
  --tmpfs /tmp --tmpfs /var/cache/atomdrift \
  -v "$(pwd):/scan:ro" \
  oci.atomdrift.org/scan:latest --no-update /scan

# Podman (add :Z on SELinux hosts)
podman run --rm --read-only \
  --tmpfs /tmp --tmpfs /var/cache/atomdrift \
  -v "$(pwd):/scan:ro,Z" \
  oci.atomdrift.org/scan:latest --no-update /scan
```

For air-gapped scans, add `--network=none` before the image and `--offline`
after it. Rules and models are baked in, so nothing needs the network.

### Server mode

Create a bearer token and a writable cache directory, then start `atomscan serve`:

```bash
mkdir -p ~/.tok ~/.cache/atomscan
openssl rand -hex 32 > ~/.tok/scan
chmod 600 ~/.tok/scan
```

With **Docker**:

```bash
docker run -d --name atomscan --restart unless-stopped \
  --read-only --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:size=1g \
  -v "$HOME/.cache/atomscan:/var/cache/atomdrift" \
  -v "$HOME/.tok/scan:/etc/atomscan/token:ro" \
  -p 127.0.0.1:49999:49999 \
  oci.atomdrift.org/scan:latest \
    serve \
    --bind=0.0.0.0:49999 \
    --allow-cidr=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 \
    --token-file=/etc/atomscan/token \
    --no-update
```

With **Podman** (rootless; drop `:Z` if SELinux is off):

```bash
podman run -d --name atomscan --restart unless-stopped \
  --read-only --userns=keep-id \
  --tmpfs /tmp:size=1g \
  -v "$HOME/.cache/atomscan:/var/cache/atomdrift:Z" \
  -v "$HOME/.tok/scan:/etc/atomscan/token:ro,Z" \
  -p 127.0.0.1:49999:49999 \
  oci.atomdrift.org/scan:latest \
    serve \
    --bind=0.0.0.0:49999 \
    --allow-cidr=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 \
    --token-file=/etc/atomscan/token \
    --no-update
```

Check that it is live:

```bash
curl -fsS http://127.0.0.1:49999/healthz
curl -fsS -H "Authorization: Bearer $(cat ~/.tok/scan)" \
  -X POST 'http://127.0.0.1:49999/v1/analyze?purl=pkg:npm/left-pad@1.3.0'
```

See [Server API](SERVER_API.md) for all endpoints and flags.

## Kubernetes

Kubernetes deployments assume server mode.
[packaging/k8s/atomscan.yaml](../packaging/k8s/atomscan.yaml) is a single-file
production manifest that pulls `oci.atomdrift.org/scan:latest` and configures:

- **Hardened pods**: `restricted` Pod Security Standards, non-root (`65532`),
  read-only rootfs, dropped capabilities, a dedicated `ServiceAccount` with no
  API token, and a `NetworkPolicy`.
- **Zero-downtime rollouts**: 2 replicas, `maxUnavailable: 0`,
  `PodDisruptionBudget`, zone/node spread constraints, a 5s distroless `preStop`
  drain delay, and a 75s grace period matched to `atomscan serve`'s shutdown.
- **Cgroup-aware sizing**: `--max-rss-gb=0` tracks the pod's memory limit, and
  `CLEAVE_RAYON_THREADS` reads `limits.cpu` via the Downward API so large nodes
  never oversubscribe a CPU-capped pod.

The manifest omits the bearer-token `Secret` on purpose, so `kubectl apply` can
never overwrite a live production token.

### Generic cluster

Create the namespace and token, apply the manifest, and wait for both replicas:

```bash
kubectl create namespace atomscan --dry-run=client -o yaml | kubectl apply -f -
kubectl -n atomscan create secret generic atomscan-auth \
  --from-literal=token="$(openssl rand -hex 32)" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl apply -f packaging/k8s/atomscan.yaml
kubectl -n atomscan rollout status deployment/atomscan
```

<details>
<summary>Using the Zero-Day feed (<code>oci.atomdrift.org/scanz</code>)?</summary>

Create an `imagePullSecret`, attach it to the `atomscan` ServiceAccount, and
point the Deployment at `scanz:latest` with `imagePullPolicy: Always` (works
across generic clusters, Minikube, and GKE with no YAML edits):

```bash
kubectl -n atomscan create secret docker-registry atomdrift-reg \
  --docker-server=oci.atomdrift.org \
  --docker-username=atomdrift \
  --docker-password="$SCAN_TOKEN" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n atomscan patch serviceaccount atomscan \
  -p '{"imagePullSecrets":[{"name":"atomdrift-reg"}]}'

kubectl -n atomscan set image deployment/atomscan \
  atomscan=oci.atomdrift.org/scanz:latest
kubectl -n atomscan patch deployment atomscan \
  -p '{"spec":{"template":{"spec":{"containers":[{"name":"atomscan","imagePullPolicy":"Always"}]}}}}'
kubectl -n atomscan rollout status deployment/atomscan
```

</details>

Verify over port-forward:

```bash
kubectl -n atomscan port-forward svc/atomscan 49999:49999 &
curl -fsS http://127.0.0.1:49999/healthz

TOKEN=$(kubectl -n atomscan get secret atomscan-auth -o jsonpath='{.data.token}' | base64 -d)
curl -fsS -H "Authorization: Bearer $TOKEN" \
  -X POST 'http://127.0.0.1:49999/v1/analyze?purl=pkg:npm/left-pad@1.3.0'
```

### Minikube

Start a cluster with room for two replicas plus a rolling surge pod, then run
the generic cluster commands above:

```bash
minikube start --cpus=4 --memory=6144 --cni=calico
```

Testing a locally built image instead of `oci.atomdrift.org`? Run `make k8s-verify` to
build the host tarball, load it into Minikube, deploy the manifest, and run the
full assertion suite.

### Google Kubernetes Engine (GKE)

`atomscan.yaml` runs unmodified on both **GKE Autopilot** and **GKE Standard** —
it already satisfies Autopilot's `restricted` security rules and explicit
CPU, memory, and ephemeral-storage bounds.

Point `kubectl` at your cluster, then run the generic cluster commands above:

```bash
gcloud container clusters get-credentials CLUSTER_NAME \
  --region REGION --project PROJECT_ID
```

Two GKE notes:

- **Load Balancer / Gateway health checks**: If a GKE Load Balancer or Gateway
  probes pods directly via container-native NEGs, add Google's health-check
  ranges (`35.191.0.0/16,130.211.0.0/22`) to `--allow-cidr` so `/healthz`
  succeeds.
- **Keep it private**: Terminate TLS at an Internal Application Load Balancer
  or Gateway. `atomscan serve` speaks plain HTTP and should never sit directly
  on a public IP.

## Google Cloud Run

Cloud Run gives you scale-to-zero HTTPS in front of `atomscan serve` with no
cluster to manage. Because Cloud Run only pulls from Artifact Registry, mirror
the image once, store a bearer token in Secret Manager, and deploy.

1. Mirror the image into Artifact Registry:

   ```bash
   gcloud artifacts repositories create atomscan \
     --repository-format=docker --location=us-central1
   crane copy oci.atomdrift.org/scan:latest \
     us-central1-docker.pkg.dev/PROJECT_ID/atomscan/scan:latest
   ```

   <details>
   <summary>Using the Zero-Day feed (<code>oci.atomdrift.org/scanz</code>)?</summary>

   Log in to `oci.atomdrift.org` once before mirroring, then use `scanz:latest`
   in `crane copy` and `--image` below:

   ```bash
   crane auth login oci.atomdrift.org -u atomdrift -p "$SCAN_TOKEN"
   crane copy oci.atomdrift.org/scanz:latest \
     us-central1-docker.pkg.dev/PROJECT_ID/atomscan/scanz:latest
   ```

   </details>

2. Create the bearer-token secret and let Cloud Run read it:

   ```bash
   openssl rand -hex 32 | tr -d '\n' | gcloud secrets create atomscan-auth \
     --replication-policy=automatic --data-file=-

   PROJECT_NUM=$(gcloud projects describe PROJECT_ID --format='value(projectNumber)')
   gcloud secrets add-iam-policy-binding atomscan-auth \
     --member="serviceAccount:${PROJECT_NUM}-compute@developer.gserviceaccount.com" \
     --role=roles/secretmanager.secretAccessor
   ```

3. Deploy publicly with bearer-token auth required on every API route:

   ```bash
   gcloud run deploy atomscan \
     --region=us-central1 \
     --image=us-central1-docker.pkg.dev/PROJECT_ID/atomscan/scan:latest \
     --port=49999 --cpu=2 --memory=4Gi --concurrency=6 --timeout=300 \
     --execution-environment=gen2 \
     --allow-unauthenticated \
     --set-env-vars=CLEAVE_RAYON_THREADS=2 \
     --set-secrets=/etc/atomscan/token=atomscan-auth:latest \
     --args="serve,--bind=0.0.0.0:49999,--allow-cidr=169.254.0.0/16,--token-file=/etc/atomscan/token,--workers=6,--no-update" \
     --startup-probe=httpGet.path=/healthz,httpGet.port=49999,periodSeconds=5,timeoutSeconds=3,failureThreshold=30
   ```

   `--allow-cidr=169.254.0.0/16` admits Cloud Run's local proxy and health
   probes. Prefer GCP IAM instead of a shared bearer token? Drop
   `--allow-unauthenticated`, `--set-secrets`, and `--token-file`.

4. Test it (pass `-d ''` on bodyless `POST` requests so Google's frontend gets
   a `Content-Length` header; Cloud Run reserves `/healthz` for internal probes):

   ```bash
   URL=$(gcloud run services describe atomscan --region=us-central1 --format='value(status.url)')
   TOKEN=$(gcloud secrets versions access latest --secret=atomscan-auth)

   curl -fsS -H "Authorization: Bearer $TOKEN" \
     -X POST -d '' "$URL/v1/analyze?purl=pkg:npm/left-pad@1.3.0"
   ```

## Build your own

The images are assembled with [Melange](https://github.com/chainguard-dev/melange)
and [apko](https://github.com/chainguard-dev/apko) on Wolfi, with the binary,
models, bloom filters, NSRL allowlist, and traits split into separate
content-addressed layers so rebuilds only touch what changed.

Install `melange` and `apko` (plus `limactl` on macOS if you do not run Docker),
then from a checkout of this repo:

```bash
# Multi-arch (amd64 + arm64) OSS OCI layout -> out/oci/atomscan-oss.oci.tar
make oci-oss

# Build OSS + zero-day (out/oci/atomscan-zero-day.oci.tar) when SCAN_TOKEN is set
SCAN_TOKEN=... make oci

# Host-arch Docker tarball -> out/oci/atomscan-oss-host.tar (+ offline smoke test)
make oci-local

# Build locally and run the full Minikube Kubernetes assertion suite
make k8s-verify
```

By default, the build fetches and SHA-256-verifies the official release binary
for each architecture. Set `OCI_FROM_SOURCE=1` to compile `atomscan` from your
working tree inside Melange instead. On macOS, if no Docker daemon is running,
the build automatically starts a dedicated `atomscan-oci` Lima VM.

## Production checklist

- **Pin the image**: Replace `:latest` with a versioned tag or digest
  (`oci.atomdrift.org/scan:3.1.0@sha256:...`).
- **Manage secrets outside Git**: Provision `atomscan-auth` via ExternalSecrets,
  SealedSecrets, or Secret Manager. Rotate tokens with
  `kubectl -n atomscan rollout restart deployment/atomscan` (the token is read
  once at startup).
- **Tighten the network**: Scope `NetworkPolicy` `ingress.from` to the
  namespaces or pods that call `atomscan`. For air-gapped upload-only gates,
  add `--follow=none` and a deny-by-default egress policy.
- **Scale cleanly**: Keep `--workers` near `3 × limits.cpu`;
  `CLEAVE_RAYON_THREADS` and `--max-rss-gb=0` follow your pod limits
  automatically. Set `--hopper` (`SCAN_HOPPER`) to share verdicts across
  replicas.
- **Roll images to update rules**: With `--no-update` and a read-only rootfs,
  pods boot in under a second and pick up fresh daily (OSS) or 15-minute
  (zero-day) rules through standard rolling deployments.
