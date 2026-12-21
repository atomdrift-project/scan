# Google Cloud Run

Run the [Server API](SERVER_API.md) over HTTPS and scale to zero when idle.
Use Cloud Run IAM to control who can scan, or choose the
[shared token option](#shared-api-token) for clients without Google accounts.

## Copy the image

Use [crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane)
to copy the [image](containers.md) into your active Google Cloud project.

<details>
<summary>Use the Zero-Day feed</summary>

Set `SCAN_TOKEN` to your [Atomdrift token](https://console.atomdrift.com/).
Log in, then replace `scan:latest` with `scanz:latest` in both image names.

```bash
echo "$SCAN_TOKEN" | crane auth login oci.atomdrift.org -u atomdrift --password-stdin
```

</details>

```bash
PROJECT=$(gcloud config get-value project)
IMAGE="us-central1-docker.pkg.dev/$PROJECT/atomscan/scan:latest"

gcloud artifacts repositories create atomscan \
  --repository-format=docker --location=us-central1
gcloud auth configure-docker us-central1-docker.pkg.dev
crane copy oci.atomdrift.org/scan:latest "$IMAGE"
```

## Deploy with IAM

The startup probe waits for the models to load. Each instance handles up
to six scans at a time.

```bash
gcloud run deploy atomscan --image="$IMAGE" --region=us-central1 \
  --no-allow-unauthenticated --execution-environment=gen2 \
  --port=49999 --cpu=2 --memory=4Gi --concurrency=6 \
  --args=serve,--bind=0.0.0.0:49999,--allow-cidr=169.254.0.0/16,--workers=6,--no-update \
  --startup-probe=httpGet.path=/healthz,httpGet.port=49999,failureThreshold=15
```

To update rules, repeat `crane copy` and deploy a new revision.

## Scan a package

Use a Google account with [permission to invoke the service](https://docs.cloud.google.com/run/docs/authenticating/developers).

```bash
URL=$(gcloud run services describe atomscan --region=us-central1 \
  --format='value(status.url)')
TOKEN=$(gcloud auth print-identity-token)

curl -fsS -H "Authorization: Bearer $TOKEN" \
  -d '' "$URL/v1/analyze?purl=pkg:npm/left-pad@1.3.0"
```

## Shared API token

<details>
<summary>Deploy with a bearer token instead of IAM</summary>

After copying the image, use the commands below in place of the IAM
deployment. The service is public. `atomscan` checks a
[bearer token](SERVER_API.md#authentication) on every route except `/healthz`.

Store the token in Secret Manager and grant the default service account access.

```bash
openssl rand -hex 32 | gcloud secrets create atomscan-auth --data-file=-
NUMBER=$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')
gcloud secrets add-iam-policy-binding atomscan-auth \
  --member="serviceAccount:$NUMBER-compute@developer.gserviceaccount.com" \
  --role=roles/secretmanager.secretAccessor
```

Mount the token read-only at startup.

```bash
ARGS=serve,--bind=0.0.0.0:49999,--allow-cidr=169.254.0.0/16,--workers=6,--no-update

gcloud run deploy atomscan --image="$IMAGE" --region=us-central1 \
  --allow-unauthenticated --execution-environment=gen2 \
  --port=49999 --cpu=2 --memory=4Gi --concurrency=6 \
  --set-secrets=/etc/atomscan/token=atomscan-auth:latest \
  --args="$ARGS,--token-file=/etc/atomscan/token" \
  --startup-probe=httpGet.path=/healthz,httpGet.port=49999,failureThreshold=15
```

Use this token in the [scan example](#scan-a-package).

```bash
TOKEN=$(gcloud secrets versions access latest --secret=atomscan-auth)
```

</details>
