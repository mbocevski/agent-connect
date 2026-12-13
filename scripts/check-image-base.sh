#!/usr/bin/env bash
# Check that a built relay or directory image is built on the base its
# Dockerfile pins: the base's layers are the first layers of the image. A
# Dockerfile edited without its base, a cached stage or a base resolved by tag
# instead of by digest would show here, not in the scan of an image nobody
# knows the base of. It shows that the pin was used, not that nothing sits
# between it and the Dockerfile's own layers.
# Usage: scripts/check-image-base.sh <relay|directory> <image> [platform]
set -euo pipefail

component=${1:?usage: check-image-base.sh <relay|directory> <image> [platform]}
image=${2:?image}
platform=${3:-}

here=$(cd "$(dirname "$0")/.." && pwd)
dockerfile="${AC_DOCKERFILE:-$here/$component/Dockerfile}" # AC_DOCKERFILE: for tests
[ -f "$dockerfile" ] || {
    echo "no $dockerfile" >&2
    exit 2
}

# The last stage's base: the last FROM line.
base=$(awk 'toupper($1) == "FROM" { ref = ""; for (i = 2; i <= NF; i++) if ($i !~ /^--/) { ref = $i; break } } END { print ref }' "$dockerfile")
case "$base" in
*@sha256:*) ;;
*)
    echo "$dockerfile: the final stage's base '$base' is not pinned by digest" >&2
    exit 1
    ;;
esac

platform_args=()
if [ -n "$platform" ]; then
    platform_args=(--platform "$platform")
fi

docker pull --quiet "${platform_args[@]}" "$base" >/dev/null
base_layers=$(docker image inspect --format '{{json .RootFS.Layers}}' "$base")
image_layers=$(docker image inspect --format '{{json .RootFS.Layers}}' "$image")

if jq -e --argjson base "$base_layers" '.[0:($base | length)] == $base' <<<"$image_layers" >/dev/null; then
    echo "base: $component's image starts with the layers of $base"
else
    echo "base: $component's image does not start with the layers of $base (its Dockerfile's final stage)" >&2
    echo "  base layers:  $base_layers" >&2
    echo "  image layers: $image_layers" >&2
    exit 1
fi
