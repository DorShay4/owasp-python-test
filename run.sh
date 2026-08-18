#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

JOBS=20

while getopts "j:" opt; do
  case "$opt" in
    j) JOBS="$OPTARG" ;;
    *) echo "Usage: $0 [-j JOBS]" >&2; exit 1 ;;
  esac
done

bash init.sh

cd benchmark
hyenas run -j "$JOBS"

