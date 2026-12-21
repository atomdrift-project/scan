# Running Atomdrift Scan on Kubernetes

[atomscan.yaml](atomscan.yaml) deploys `atomscan serve` with read-only rootfs,
non-root execution (`uid/gid 65532`), `/healthz` probes, bearer-token
authentication, and pre-baked rules, models, bloom filters, and NSRL allowlist.

## Minikube Quickstart

To test a locally built image without pushing to a registry:

```sh
make oci-local
minikube image load out/oci/atomscan-oss-host.tar
kubectl apply -f packaging/k8s/atomscan.yaml
kubectl -n atomscan set image deployment/atomscan \
  atomscan="docker.io/atomdrift/scan:$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
kubectl -n atomscan rollout status deployment/atomscan
```

Or pull directly from Docker Hub:

```sh
kubectl apply -f packaging/k8s/atomscan.yaml
kubectl -n atomscan rollout status deployment/atomscan
```

Verify the server via port-forward:

```sh
kubectl -n atomscan port-forward svc/atomscan 49999:49999 &
curl -fsS http://127.0.0.1:49999/healthz

TOKEN=$(kubectl -n atomscan get secret atomscan-auth -o jsonpath='{.data.token}' | base64 -d)
curl -fsS -H "Authorization: Bearer $TOKEN" \
  -X POST 'http://127.0.0.1:49999/v1/analyze?purl=pkg:npm/left-pad@1.3.0'
```

## Production Checklist

1. **Rotate the API token**: Replace the sample `atomscan-auth` Secret with a
   random token (at least 16 bytes from the RFC 6750 `token68` alphabet) managed
   by your secret store, or create it imperatively:

   ```sh
   kubectl -n atomscan create secret generic atomscan-auth \
     --from-literal=token="$(openssl rand -base64 32 | tr -d '=')" \
     --dry-run=client -o yaml | kubectl apply -f -
   ```

2. **Pin image tags or digests**: Use dated tags (`docker.io/atomdrift/scan:3.1.0-YYYYMMDD`)
   or immutable `@sha256:...` digests rather than `:latest`, and set
   `imagePullPolicy: Always` if you track a floating tag.

3. **TLS termination & NetworkPolicy**: `atomscan serve` speaks plain HTTP
   (see [SERVER_API.md](../../docs/SERVER_API.md#security)). Terminate TLS at an
   Ingress/Gateway or service mesh, and restrict the `NetworkPolicy` `ingress`
   block to only the namespaces/pods that submit scans.

4. **Memory & concurrency sizing**: `--max-rss-gb=0` (the default) automatically
   reads the pod's cgroup memory ceiling (`resources.limits.memory`). Increase
   CPU/memory limits and set `--workers=N` if your workload handles high
   concurrent archive unpacking.

5. **Rules freshness**: With `--no-update` and `readOnlyRootFilesystem: true`,
   pods start immediately from the pre-baked rules/models/bloom/NSRL layers and
   receive updates via normal rolling deployments. If you run long-lived pods
   that should refresh on restart instead, remove `--no-update` and mount a
   writable volume or remove `readOnlyRootFilesystem: true`.
