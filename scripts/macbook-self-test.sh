#!/bin/bash
set -euo pipefail

# Run this on the MacBook after transferring the signed app and private profile.
SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" && pwd)
APP=${MAC_PERMISSIONS_APP:-"$SCRIPT_DIR/Mac Permissions.app"}
PROFILE=${1:-"$SCRIPT_DIR/Mini Connection.macpermissions"}
CONTROLLER="$APP/Contents/MacOS/Controller"

if [[ ! -x "$CONTROLLER" ]]; then
    echo "Controller not found. Set MAC_PERMISSIONS_APP to the unpacked Mac Permissions.app." >&2
    exit 2
fi
if [[ ! -f "$PROFILE" ]]; then
    echo "Private connection profile not found: $PROFILE" >&2
    exit 2
fi

exec "$CONTROLLER" --self-test --profile "$PROFILE"
