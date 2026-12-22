#!/usr/bin/env bash
# Fetch Trivy's vulnerability database before the scan. Only the download is retried: the scan
# runs once afterwards with --skip-db-update, which refuses to run without a database, so its
# findings still fail on the first run. Trivy moves to its second repository only on some
# registry responses, not when a name cannot be resolved, so each attempt starts from the next
# repository in turn.
set -euo pipefail

IFS=, read -r -a repositories <<< "${TRIVY_DB_REPOSITORY:-mirror.gcr.io/aquasec/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2}"
attempts=${TRIVY_DB_ATTEMPTS:-4}
delay=${TRIVY_DB_RETRY_DELAY:-15}
[[ ${#repositories[@]} -ge 1 && $attempts =~ ^[1-9][0-9]?$ && $delay =~ ^[0-9]+$ ]] || {
  printf 'trivy-db: expected repositories, 1-99 attempts and a delay in seconds\n' >&2
  exit 64
}

count=${#repositories[@]}
attempt=1
while :; do
  first=$(( (attempt - 1) % count ))
  order=()
  for (( i = 0; i < count; i++ )); do
    order+=("${repositories[(first + i) % count]}")
  done
  sources=$(IFS=,; printf '%s' "${order[*]}")
  printf 'trivy-db: attempt %d of %d from %s\n' "$attempt" "$attempts" "$sources" >&2
  if trivy fs --download-db-only --no-progress --db-repository "$sources"; then
    exit 0
  fi
  if (( attempt >= attempts )); then
    printf 'trivy-db: no vulnerability database after %d attempts; the security scan cannot run\n' "$attempts" >&2
    exit 1
  fi
  printf 'trivy-db: download failed; retrying in %d seconds\n' "$delay" >&2
  sleep "$delay"
  delay=$(( delay * 2 ))
  attempt=$(( attempt + 1 ))
done
