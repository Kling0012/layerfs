#!/bin/sh
# Sleep until a Workstation's TTL minus a safety margin, then commit the directory.
#   layerfs_nofuse_ttl.sh [--margin-seconds N] [layerfs_nofuse.py args...]
# The TTL comes from LAYERFS_NOFUSE_TTL_SECONDS (seconds from now, required).
# The remaining arguments go to `layerfs_nofuse.py commit`, for example: /work --caller me -m "ttl commit".
set -eu
margin=60
if [ "${1:-}" = "--margin-seconds" ]; then
  [ $# -ge 2 ] || { echo "layerfs_nofuse_ttl: --margin-seconds needs a value" >&2; exit 2; }
  margin=$2
  shift 2
fi
ttl=${LAYERFS_NOFUSE_TTL_SECONDS:-}
case "$ttl:$margin" in :* | *: | *[!0-9:]*) echo "layerfs_nofuse_ttl: set LAYERFS_NOFUSE_TTL_SECONDS and use whole-second margins" >&2; exit 2 ;; esac
[ $# -ge 1 ] || { echo "layerfs_nofuse_ttl: give the commit arguments (DIRECTORY ...)" >&2; exit 2; }
wait_for=$((ttl - margin))
[ "$wait_for" -gt 0 ] || wait_for=0
sleep "$wait_for"
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$here/layerfs_nofuse.py" commit "$@"
