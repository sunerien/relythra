#!/usr/bin/env bash
set -euo pipefail
umask 077

mode=${1:-report}
case "$mode" in report|gate) ;; *) exit 2 ;; esac
root=$(git rev-parse --show-toplevel)
cd "$root"
sha=$(git rev-parse HEAD)
# Build only committed sources and mount the cases separately. No truth,
# repository metadata or credentials in the scratch image.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/relythra-build.XXXXXXXX")
out=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/relythra-pairs-XXXXXXXX")
printf 'Evaluation artifacts: %s\n' "$out"
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/src" "$tmp/image"
git archive "$sha" go.mod go.sum internal test/evaluation | tar -x -C "$tmp/src"
platform=$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')
case "$platform" in linux/arm64|linux/amd64) ;; *) echo "Unsupported Docker platform" >&2; exit 2 ;; esac
(
  cd "$tmp/src"
  CGO_ENABLED=0 GOOS=linux GOARCH="${platform#linux/}" GOWORK=off go build -mod=readonly -trimpath -o "$tmp/image/evaluate" ./test/evaluation
)
docker build --platform "$platform" --iidfile "$tmp/id" -f - "$tmp/image" <<'DOCKER'
FROM scratch
COPY --chmod=0555 evaluate /evaluate
ENTRYPOINT ["/evaluate"]
DOCKER
image=$(cat "$tmp/id")
docker run --rm --platform "$platform" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  -v "$tmp/src/test/evaluation/cases:/cases:ro" -v "$out:/results" \
  "$image" "$sha" "$image" "$mode"
