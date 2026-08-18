#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

# Initialize and fetch submodules
git submodule init
git submodule update --recursive

# Create symbolic link (idempotent)
ln -sfn ../hyenas-config benchmark/.hyenas-config
