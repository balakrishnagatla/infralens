#!/usr/bin/env bash
# Turns the applied demo into a realistic morning: a rollout right before the crash loop,
# a finished export job leaving its volume behind, and a deleted claim leaving a Released volume.
set -euo pipefail
kubectl -n shop wait --for=condition=complete job/export-once --timeout=180s
kubectl -n shop wait --for=jsonpath='{.status.phase}'=Bound pvc/temp-claim --timeout=60s
kubectl -n shop delete pvc temp-claim --wait=true
kubectl -n shop annotate deployment/payment-api kubernetes.io/change-cause="ci: release 2.4.0 (DB_POOL_MAX 50 -> 20)" --overwrite
kubectl -n shop set env deployment/payment-api DB_POOL_MAX=20
echo "demo ready: give it ~60s for the crash loop and OOM kill to show up"
