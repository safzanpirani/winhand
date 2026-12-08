#!/bin/sh
# Cross-compile the Windows release exe with cargo-xwin and stage it in dist/ with its SHA-256.
set -eu
cd "$(dirname "$0")/.."

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ -n "$version" ] || { echo 'build-release: no version in Cargo.toml' >&2; exit 2; }
target=x86_64-pc-windows-msvc
name="winhand-$version-$target.exe"

cargo xwin build --release --locked --target "$target" -p winhand
mkdir -p dist
cp "target/$target/release/winhand.exe" "dist/$name"
if command -v sha256sum >/dev/null; then sum=$(sha256sum "dist/$name" | cut -d' ' -f1); else sum=$(shasum -a 256 "dist/$name" | cut -d' ' -f1); fi
printf '%s  %s\n' "$sum" "$name" > "dist/$name.sha256"
echo "dist/$name"
echo "sha256 $sum"
