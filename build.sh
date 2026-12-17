#!/bin/sh
set -eu

cd "$(dirname "$0")"
cargo build --release
mkdir -p build
cp artifacts/release/vmp-unpack build/vmp-unpack
echo build/vmp-unpack