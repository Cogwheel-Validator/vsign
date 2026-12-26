#!/usr/bin/env bash
# Builds the pinned OpenSSL that the plugin links statically, as
# third_party/openssl-<version>/{include,lib/libcrypto.a}. Does nothing if that
# is already there. The system's OpenSSL is never used.
#
#   scripts/openssl.sh             # build it
#   scripts/openssl.sh --version   # print the pinned version
#
# Needs curl, perl, make and a C compiler. To update: change both lines below
# and the paths in internal/ossl/{ossl.go,compile_flags.txt}. The checksum is in
# the release's .sha256 file on GitHub.
set -euo pipefail
version=4.1.1
sha256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62

[[ "${1:-}" == --version ]] && { echo "$version"; exit; }

cd "$(dirname "$0")/.."
out="$PWD/third_party/openssl-$version"
[[ -f "$out/lib/libcrypto.a" ]] && exit

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/openssl.tar.gz" \
  "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz"
echo "$sha256  $work/openssl.tar.gz" | sha256sum -c - > /dev/null
tar -xzf "$work/openssl.tar.gz" -C "$work"
cd "$work/openssl-$version"

# no-autoload-config: never read an openssl.cnf
{
  ./Configure no-shared no-apps no-tests no-docs no-module no-dso no-legacy no-autoload-config \
    --prefix=/nonexistent --openssldir=/nonexistent
  make -j"$(nproc)" build_generated
  make -j"$(nproc)" libcrypto.a
} > "$work/build.log" 2>&1 || { tail -40 "$work/build.log" >&2; exit 1; }

rm -rf "$out"
mkdir -p "$out/include" "$out/lib"
cp -r include/openssl "$out/include/"
cp LICENSE.txt "$out/"
# Last, and in one step: its presence means the build is complete
cp libcrypto.a "$out/lib/.libcrypto.a"
mv "$out/lib/.libcrypto.a" "$out/lib/libcrypto.a"
