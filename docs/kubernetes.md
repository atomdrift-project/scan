# Kubernetes

You can run Atomdrift Scan on any Kubernetes cluster with Linux nodes.
The [manifest](../packaging/k8s/atomscan.yaml) targets Kubernetes 1.30+
and runs two replicas of the [Server API](SERVER_API.md) behind a ClusterIP
service. Pods run as non-root with a read-only root filesystem.

If `kubectl` already points to your cluster, [deploy the server](#deploy-the-server).
Otherwise, here are three common ways to get started.

<details>
<summary>Start Minikube</summary>

```bash
minikube start --cpus=4 --memory=6144 --cni=calico
```

To test a [local build](containers.md#build-your-own-image), run `make k8s-verify`
on a disposable cluster. It **deletes the `atomscan` namespace** after testing.

</details>

<details>
<summary>Connect to GKE Autopilot or Standard</summary>

```bash
gcloud container clusters get-credentials CLUSTER_NAME \
  --region REGION --project PROJECT_ID
```

If a GKE load balancer probes pods directly, add
`--allow-cidr=private,35.191.0.0/16,130.211.0.0/22` to `args` in the manifest.

</details>

<details>
<summary>Connect to Amazon EKS</summary>

```bash
aws eks update-kubeconfig --region REGION --name CLUSTER_NAME
```

</details>

## Deploy the server

Create the namespace and API token once. Reapplying the manifest preserves the token.

```bash
kubectl create namespace atomscan
kubectl -n atomscan create secret generic atomscan-auth \
  --from-literal=token="$(openssl rand -hex 32)"
```

<details>
<summary>Use the Zero-Day feed</summary>

Set `SCAN_TOKEN` to your [Atomdrift token](https://console.atomdrift.com/)
and create a registry secret.

```bash
kubectl -n atomscan create secret docker-registry atomdrift-reg \
  --docker-server=oci.atomdrift.org --docker-username=atomdrift \
  --docker-password="$SCAN_TOKEN"
```

In the Deployment, add `imagePullSecrets: [{name: atomdrift-reg}]` alongside
`serviceAccountName`. Set `image` to `oci.atomdrift.org/scanz:latest` and
`imagePullPolicy` to `Always`.

</details>

From the repository root, deploy and wait for both replicas.

```bash
kubectl apply -f packaging/k8s/atomscan.yaml
kubectl -n atomscan rollout status deployment/atomscan
```

<details>
<summary>Quick one-line test deployment (no manifest)</summary>

```bash
kubectl create deployment atomscan --image=oci.atomdrift.org/scan --port=49999 -- atomscan serve
kubectl expose deployment atomscan --port=49999
```

</details>

## Scan a package

Leave the port forward running in one terminal.

```bash
kubectl -n atomscan port-forward svc/atomscan 49999:49999
```

In another terminal, read the token and submit a package.

```bash
TOKEN=$(kubectl -n atomscan get secret atomscan-auth \
  -o jsonpath='{.data.token}' | base64 -d)

curl -fsS -H "Authorization: Bearer $TOKEN" \
  -d '' 'http://127.0.0.1:49999/v1/analyze?purl=pkg:npm/left-pad@1.3.0'
```

## In production

- Pin the [image](containers.md) by digest. Deploy a new digest to update rules.
- Keep `atomscan-auth` in a secret manager. After rotation, run
  `kubectl -n atomscan rollout restart deployment/atomscan`.
- Terminate TLS at an internal gateway and restrict `NetworkPolicy` ingress
  to callers. For isolated, upload-only scans, set `--follow=none` and deny egress.
- Workers, threads, and memory follow pod limits automatically.
  Use [`--hopper`](SERVER_API.md#running-the-server) to share verdicts across replicas.
