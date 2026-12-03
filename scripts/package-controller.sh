#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
build_dir=${MAC_PERMISSIONS_BUILD_DIR:-build}
release_dir="$build_dir/releases"
app="$build_dir/Mac Permissions.app"
archive=Mac-Permissions-MacBook.zip
mkdir -p "$release_dir"
codesign --verify --strict "$app"
staging=$(mktemp -d "$release_dir/.package.XXXXXX")
trap 'rm -rf "$staging"' EXIT
mkdir "$staging/payload"
ditto "$app" "$staging/payload/Mac Permissions.app"
cp scripts/macbook-self-test.sh "$staging/payload/macbook-self-test.sh"
chmod 755 "$staging/payload/macbook-self-test.sh"
ditto -c -k --sequesterRsrc "$staging/payload" "$staging/$archive"
(cd "$staging" && /usr/bin/shasum -a 256 "$archive") > "$staging/SHA256SUMS.txt"
/usr/bin/python3 - "$staging" "$release_dir" "$archive" <<'PY'
import fcntl
import pathlib
import sys


staging, release = map(pathlib.Path, sys.argv[1:3])
archive = sys.argv[3]
checksum = release / "SHA256SUMS.txt"
with (release / ".package.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    # Clear the old checksum before changing the ZIP so an interrupted publish leaves no stale pair.
    checksum.unlink(missing_ok=True)
    (staging / archive).replace(release / archive)
    (staging / checksum.name).replace(checksum)
PY
echo "Packaged $release_dir/$archive"
