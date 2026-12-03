#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

# The platform deliberately uses Docker's classic builder.  Keep the local
# layer cache: never add --no-cache and never prune as part of deployment.
export DOCKER_BUILDKIT=0
export COMPOSE_DOCKER_CLI_BUILD=0
export COMPOSE_BAKE=false

proxy_args=()
if [[ -n "${BUILD_HTTP_PROXY:-}" ]]; then
  proxy_args+=(--build-arg "HTTP_PROXY=${BUILD_HTTP_PROXY}" --build-arg "HTTPS_PROXY=${BUILD_HTTP_PROXY}")
fi

docker build -t yunzhou-control-backend:latest ./backend
docker build "${proxy_args[@]}" -t yunzhou-control-web:latest ./frontend
# Bring API workers up first.  Waiting for API health before recreating the
# web proxy avoids an otherwise healthy platform briefly losing its UI when
# Compose observes the API during its health-check transition.
docker compose up -d --no-build db api worker
api_container="$(docker compose ps -q api)"
for _ in {1..30}; do
  status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$api_container" 2>/dev/null || true)"
  if [[ "$status" == "healthy" || "$status" == "running" ]]; then
    break
  fi
  sleep 2
done
if [[ "$status" != "healthy" && "$status" != "running" ]]; then
  docker compose logs --tail=120 api
  exit 1
fi
docker compose up -d --no-build web
docker compose ps
