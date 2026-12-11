#!/usr/bin/env bash
# Deploy SecureFlow (pipeline API + dashboard + MCP lab) to Google Cloud Run.
#
# Run this on a laptop where you are logged in:  gcloud auth login
# Usage:  PROJECT_ID=my-project GEMINI_API_KEY=... bash scripts/deploy_cloud_run.sh
# Optional: REGION (default us-central1), SECUREFLOW_MODEL, SECUREFLOW_VICTIM_MODEL,
#           GITHUB_TOKEN + GITHUB_REPO for real draft PRs.
set -euo pipefail

: "${PROJECT_ID:?set PROJECT_ID}"
: "${GEMINI_API_KEY:?set GEMINI_API_KEY}"
REGION="${REGION:-us-central1}"
SERVICE="${SERVICE:-secureflow}"
MODEL="${SECUREFLOW_MODEL:-gemini-3.5-flash}"
VICTIM="${SECUREFLOW_VICTIM_MODEL:-$MODEL}"

gcloud config set project "$PROJECT_ID"

echo "1/5 Enabling APIs (Cloud Run, Cloud Build, Artifact Registry, DLP, Firestore, Secret Manager)"
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  dlp.googleapis.com firestore.googleapis.com secretmanager.googleapis.com

echo "2/5 Firestore database (skipped if it already exists)"
gcloud firestore databases create --location="$REGION" 2>/dev/null || true

echo "3/5 Storing secrets in Secret Manager"
put_secret() {
  if gcloud secrets describe "$1" >/dev/null 2>&1; then
    printf '%s' "$2" | gcloud secrets versions add "$1" --data-file=-
  else
    printf '%s' "$2" | gcloud secrets create "$1" --data-file=-
  fi
}
put_secret secureflow-gemini-key "$GEMINI_API_KEY"
SECRETS="GEMINI_API_KEY=secureflow-gemini-key:latest"
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  put_secret secureflow-github-token "$GITHUB_TOKEN"
  SECRETS="$SECRETS,GITHUB_TOKEN=secureflow-github-token:latest"
fi

echo "4/5 Letting the Cloud Run service account use DLP, Firestore and the secrets"
SA="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')-compute@developer.gserviceaccount.com"
for role in roles/dlp.user roles/datastore.user roles/secretmanager.secretAccessor; do
  gcloud projects add-iam-policy-binding "$PROJECT_ID" --member="serviceAccount:$SA" --role="$role" --condition=None >/dev/null
done

echo "5/5 Building and deploying (takes a few minutes)"
ENV="GOOGLE_GENAI_USE_VERTEXAI=False,GOOGLE_CLOUD_PROJECT=$PROJECT_ID,SECUREFLOW_DLP=1,SECUREFLOW_FIRESTORE=1"
ENV="$ENV,SECUREFLOW_MODEL=$MODEL,SECUREFLOW_VICTIM_MODEL=$VICTIM"
[[ -n "${GITHUB_REPO:-}" ]] && ENV="$ENV,GITHUB_REPO=$GITHUB_REPO"
gcloud run deploy "$SERVICE" --source . --region "$REGION" \
  --memory 2Gi --cpu 2 --timeout 900 --concurrency 10 --max-instances 2 \
  --allow-unauthenticated --set-env-vars "$ENV" --set-secrets "$SECRETS"

URL="$(gcloud run services describe "$SERVICE" --region "$REGION" --format='value(status.url)')"
echo
echo "Deployed. Dashboard: $URL/dashboard"
echo "Note: --allow-unauthenticated makes the dashboard public for the demo. Remove the service after the event."
