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
mv -f "$staging/$archive" "$release_dir/$archive"
mv -f "$staging/SHA256SUMS.txt" "$release_dir/SHA256SUMS.txt"
echo "Packaged $release_dir/$archive"
