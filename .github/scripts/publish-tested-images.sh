#!/usr/bin/env bash
# Promote the two qualified Compose images instead of rebuilding for publication.
set -euo pipefail
images_dir=${1:?missing tested image directory}
mode=${2:-verify-only}
[[ "$mode" == verify-only || "$mode" == publish ]]
repository=decryptus/certlord
: "${VERSION:?missing version}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+((a|b|rc)[0-9]+)?$ ]]
export repository VERSION

# Fail closed on registry errors; do not overwrite a stable version.
if [[ "$mode" == publish ]]; then
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
python3 - <<'PY'
import os, urllib.request, urllib.error
url = f"https://hub.docker.com/v2/repositories/{os.environ['repository']}/tags/{os.environ['VERSION']}/"
try:
    with urllib.request.urlopen(url, timeout=20):
        raise SystemExit("Stable image tag already exists; refusing to overwrite it")
except urllib.error.HTTPError as exc:
    if exc.code != 404:
        raise
PY
fi

digests=()
for runner in ubuntu-24.04 ubuntu-24.04-arm; do
    case "$runner" in
        ubuntu-24.04) architecture=amd64 ;;
        ubuntu-24.04-arm) architecture=arm64 ;;
    esac
    (
        cd "$images_dir/tested-image-$runner"
        sha256sum --check SHA256SUMS
        test "$(cat architecture)" = "$architecture"
        test "$(cat version)" = "$VERSION"
        docker load --input image.tar.gz
        test "$(docker image inspect --format '{{.Id}}' certlord-compose-test:local)" = "$(cat image-id)"
        test "$(docker image inspect --format '{{.Architecture}}' certlord-compose-test:local)" = "$architecture"
        test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' certlord-compose-test:local)" = "$VERSION"
        if [[ "$mode" == verify-only ]]; then
            exit 0
        fi
        # A unique staging tag avoids overwriting any previously published tag.
        platform_ref="$repository:$VERSION-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-$architecture"
        docker tag certlord-compose-test:local "$platform_ref"
        docker push "$platform_ref" | tee push.log
        digest=$(sed -nE 's/.*digest: (sha256:[0-9a-f]{64}).*/\1/p' push.log | tail -1)
        [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
        docker buildx imagetools inspect --raw "$repository@$digest" > manifest.json
        python3 - <<'PY'
import json
from pathlib import Path
assert json.loads(Path("manifest.json").read_text())["config"]["digest"] == Path("image-id").read_text().strip(), "Registry image differs from qualified image"
PY
        printf '%s\n' "$repository@$digest" > promoted-ref
    )
    if [[ "$mode" == publish ]]; then
        digests+=("$(cat "$images_dir/tested-image-$runner/promoted-ref")")
    fi
done

if [[ "$mode" == verify-only ]]; then
    echo "Verified both qualified image archives, IDs, versions and architectures."
    exit 0
fi
docker buildx imagetools create --tag "$repository:$VERSION" --tag "$repository:latest" "${digests[@]}"
docker buildx imagetools inspect --raw "$repository:$VERSION" > "$images_dir/version-manifest.json"
docker buildx imagetools inspect --raw "$repository:latest" > "$images_dir/latest-manifest.json"
python3 - "$images_dir" "${digests[@]}" <<'PY'
import json, sys
from pathlib import Path
directory = Path(sys.argv[1])
wanted = {ref.split("@")[1] for ref in sys.argv[2:]}
version = (directory / "version-manifest.json").read_bytes()
assert version == (directory / "latest-manifest.json").read_bytes()
manifest = json.loads(version)["manifests"]
assert {item["digest"] for item in manifest} == wanted
assert {(item["platform"]["os"], item["platform"]["architecture"]) for item in manifest} == {("linux", "amd64"), ("linux", "arm64")}
print("Published manifest contains both exact qualified platform images.")
PY
