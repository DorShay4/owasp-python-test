#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ $# -ne 1 ]; then
  echo "Usage: $0 <file>" >&2
  exit 1
fi

FILE="$1"

if [ ! -f "benchmark/testcode/$FILE" ]; then
  echo "Error: benchmark/testcode/$FILE does not exist" >&2
  exit 1
fi

bash init.sh

cd benchmark

if [ ! -e ".hyenas" ]; then
  hyenas prepare -j 10
fi

hyenas scan --file "$FILE"
#hyenas validate
#hyenas dedup
