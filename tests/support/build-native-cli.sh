#!/usr/bin/env bash
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
source_commit=$(git rev-parse HEAD)
release_tag=${AKROS_RELEASE_TAG:-}
version=${release_tag#v}
version=${version:-${VERSION:-dev}}
target=${AKROS_RUST_TARGET:-}
platform=$(uname -s)
case "$platform" in Linux|Darwin) ;; *) printf 'Unsupported native Komizo host %s\n' "$platform" >&2; exit 64 ;; esac
case "$(uname -m)" in
  x86_64|amd64) architecture=x86_64 ;;
  aarch64|arm64) architecture=arm64 ;;
  *) printf 'Unsupported native Komizo architecture\n' >&2; exit 64 ;;
esac
[[ ${AKROS_RUST_PLATFORM:-$platform} == "$platform" && ${AKROS_RUST_ARCH:-$architecture} == "$architecture" ]]

target_args=()
if [[ -n "$target" ]]; then
  target_args=(--target "$target")
fi
target_directory=${CARGO_TARGET_DIR:-.artifacts/rust-target}
release_directory="$target_directory/${target:+$target/}release"

npm --prefix app run build
test -s .artifacts/ui/index.html
SOURCE_COMMIT="$source_commit" cargo build --locked --offline --manifest-path crates/api/Cargo.toml \
  --bin komizo-api --release "${target_args[@]}"

mkdir -p .artifacts/native-api .artifacts/native-cli .artifacts/native-host .artifacts/build
suffix="${platform}_${architecture}"
api_payload="$root/.artifacts/native-api/payload_$suffix.gz"
staged_payload=$(mktemp "$api_payload.XXXXXXXX")
trap 'rm -f -- "$staged_payload"' EXIT
install -m 755 "$release_directory/komizo-api" ".artifacts/native-api/komizo-api_$suffix"
gzip -n -c "$release_directory/komizo-api" > "$staged_payload"
mv "$staged_payload" "$api_payload"
KOMIZO_VERSION="$version" KOMIZO_API_PAYLOAD="$api_payload" cargo build --locked --offline \
  --bin komizo --release "${target_args[@]}"
install -m 755 "$release_directory/komizo" ".artifacts/native-cli/komizo_$suffix"
install -m 755 "$release_directory/komizo" .artifacts/build/komizo

if [[ "$platform" == Linux ]]; then
  KOMIZO_VERSION="$version" cargo build --locked --offline --bin komizo-box --release "${target_args[@]}"
  install -m 755 "$release_directory/komizo-box" ".artifacts/native-host/komizo-box_$suffix"
  if [[ "$target" == *-linux-musl ]]; then
    for binary in komizo komizo-api komizo-box; do
      headers=$(readelf -W -l -d "$release_directory/$binary")
      if grep -Eq 'INTERP|\(NEEDED\)' <<< "$headers"; then
        printf 'The native executable %s requires an external runtime\n' "$binary" >&2
        exit 1
      fi
    done
  fi
fi

[[ $(.artifacts/build/komizo version) == "komizo $version" ]]
akros clean dist
akros package --tag "${release_tag:-build}" --binary komizo "${target_args[@]}" --output dist \
  --archive-files README.md,LICENSE
{ git rev-parse HEAD && git diff --binary HEAD --; } | shasum -a 256 > .artifacts/build/source.sha256
shasum -a 256 .artifacts/build/komizo "$api_payload" > .artifacts/build/executable.sha256
