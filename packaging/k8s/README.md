# Running Atomdrift Scan on Kubernetes

[atomscan.yaml](atomscan.yaml) is a single-file, production-ready manifest for
`atomscan serve`. It is designed for **simplicity, reliability, and efficiency**:

- **Serve mode by default**: runs `atomscan serve --no-update` directly from the
  pre-baked rules, models, bloom filters, and NSRL allowlist in the OCI image.
- **Hardened (`restricted` PSS)**: non-root (`65532:65532`), read-only rootfs,
  dropped capabilities, `RuntimeDefault` seccomp, dedicated `ServiceAccount`
  with `automountServiceAccountToken: false`, and `NetworkPolicy`.
- **High availability & zero-downtime rollouts**: 2 replicas, `maxUnavailable: 0`,
  `PodDisruptionBudget` (`minAvailable: 1`), zone/node `topologySpreadConstraints`,
  distroless `preStop.sleep` drain delay, and `terminationGracePeriodSeconds: 75`
  matched to `atomscan serve`'s internal drain timeouts.
- **Cgroup-aware efficiency**: `--max-rss-gb=0` automatically tracks the pod's
  cgroup memory limit, and `CLEAVE_RAYON_THREADS` is wired to `limits.cpu` via
  the Kubernetes Downward API so large cluster nodes never oversubscribe a
  CPU-capped pod.
- **No committed secrets**: `atomscan-auth` is created out-of-band so re-applying
  the manifest can never overwrite a rotated production token.

## Quickstart (Production or Existing Cluster)

1. Create the namespace and a random bearer-token Secret (at least 16 bytes
   from RFC 6750 `token68`; 32 random hex bytes is 64 chars):

   ```sh
   kubectl create namespace atomscan --dry-run=client -o yaml | kubectl apply -f -
   kubectl -n atomscan create secret generic atomscan-auth \
     --from-literal=token="$(openssl rand -hex 32)" \
     --dry-run=client -o yaml | kubectl apply -f -
   ```

2. Apply the manifest and wait for both replicas to become ready:

   ```sh
   kubectl apply -f packaging/k8s/atomscan.yaml
   kubectl -n atomscan rollout status deployment/atomscan
   ```

3. Verify over port-forward:

   ```sh
   kubectl -n atomscan port-forward svc/atomscan 49999:49999 &
   curl -fsS http://127.0.0.1:49999/healthz

   TOKEN=$(kubectl -n atomscan get secret atomscan-auth -o jsonpath='{.data.token}' | base64 -d)
   curl -fsS -H "Authorization: Bearer $TOKEN" \
     -X POST 'http://127.0.0.1:49999/v1/analyze?purl=pkg:npm/left-pad@1.3.0'
   ```

## Minikube Local Build & Automated Verification

To build the host-arch OCI image, load it into Minikube, deploy
`packaging/k8s/atomscan.yaml`, and run the full assertion suite (security
context, cgroup CPU/memory sizing, `/healthz`, auth enforcement, clean + hostile
uploads, verdict caching, bloom PURL lookup, and zero-downtime rolling restart):

```sh
make k8s-verify
```

Or step by step:

```sh
make oci-local
minikube image load out/oci/atomscan-oss-host.tar
sh packaging/k8s/verify-minikube.sh --image-tar out/oci/atomscan-oss-host.tar
```

> Note: `apko` tags single-arch Docker tarballs with an arch suffix (e.g.
> `oci.atomdrift.org/scan:3.1.0-arm64` or `-amd64`). `verify-minikube.sh`
> reads the exact tag from `manifest.json` inside the tarball automatically.

## Production Checklist

1. **Manage the API token**: Provision `atomscan-auth` via ExternalSecrets,
   SealedSecrets, or your secret manager. Rotating the token requires a rolling
   restart (`kubectl -n atomscan rollout restart deployment/atomscan`) because
   `atomscan serve` reads `--token-file` once at startup.

2. **Pin immutable image tags or digests**: Replace `:latest` with a dated tag
   or digest (`oci.atomdrift.org/scan:3.1.0-YYYYMMDD@sha256:...`). To run the
   15-minute zero-day feed (`oci.atomdrift.org/scanz:latest`), create a
   `docker-registry` Secret with your Atomdrift token and attach it via
   `spec.template.spec.imagePullSecrets`.

3. **TLS termination & NetworkPolicy**: `atomscan serve` speaks plain HTTP
   (see [SERVER_API.md](../../docs/SERVER_API.md#security)). Terminate TLS at an
   Ingress, Gateway, or service mesh, and narrow `NetworkPolicy` `ingress.from`
   to the exact namespaces/pods that call `atomscan`. For air-gapped upload-only
   deployments, add `--follow=none` to `args` and add a deny-by-default `Egress`
   NetworkPolicy.

4. **Scaling CPU, memory, and workers**:
   - `CLEAVE_RAYON_THREADS` tracks `resources.limits.cpu` automatically via the
     Downward API. Keep `--workers` near `3 × limits.cpu` when scaling up.
   - `--max-rss-gb=0` (default) tracks `resources.limits.memory` automatically
     and sheds load with `503` before hitting an OOMKill.
   - Without `--hopper`, each replica keeps its own verdict cache in its
     `emptyDir` `/var/cache/atomdrift`. Pass `--hopper` (or `SCAN_HOPPER`) to
     share verdicts across replicas.

5. **Rules freshness**: With `--no-update` and `readOnlyRootFilesystem: true`,
   pods start in under a second from the pre-baked layers and pick up refreshed
   rules via normal rolling image deployments.
