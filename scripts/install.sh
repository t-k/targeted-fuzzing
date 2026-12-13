#!/bin/sh
# Install prebuilt targeted-fuzzing (tf-cc, tf-cxx, libtf_fuzzer.a, tf_fuzzer.h) from GitHub Releases.
set -eu

REPO="${TF_REPO:-t-k/targeted-fuzzing}"
PREFIX="${PREFIX:-$HOME/.local}"
VERSION="${VERSION:-latest}"

OS=$(uname -s)
ARCH=$(uname -m)
case "$OS-$ARCH" in
  Linux-x86_64)   TARGET="linux-x86_64" ;;
  Darwin-arm64)   TARGET="darwin-arm64" ;;
  *)
    echo "Unsupported prebuilt platform: $OS-$ARCH (build from source with 'make engine && make install')" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  TAG=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
  [ -n "$TAG" ] || { echo "Failed to resolve latest release tag for $REPO" >&2; exit 1; }
else
  TAG="$VERSION"
fi

ARCHIVE="targeted-fuzzing-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/$REPO/releases/download/$TAG"

W=$(mktemp -d "${TMPDIR:-/tmp}/tf-install.XXXXXX")
trap 'rm -rf "$W"' EXIT

echo "Downloading $ARCHIVE..."
curl -fsSL "$BASE_URL/$ARCHIVE" -o "$W/$ARCHIVE"
curl -fsSL "$BASE_URL/SHA256SUMS.txt" -o "$W/SHA256SUMS.txt"

(
  cd "$W"
  if command -v sha256sum >/dev/null 2>&1; then
    grep "  $ARCHIVE\$" SHA256SUMS.txt | sha256sum -c -
  elif command -v shasum >/dev/null 2>&1; then
    grep "  $ARCHIVE\$" SHA256SUMS.txt | shasum -a 256 -c -
  else
    echo "Neither sha256sum nor shasum found; cannot verify checksum" >&2
    exit 1
  fi
)

tar -xzf "$W/$ARCHIVE" -C "$W"
SRC="$W/targeted-fuzzing-${TAG}-${TARGET}"
mkdir -p "$PREFIX/bin" "$PREFIX/lib" "$PREFIX/include"
install -m 755 "$SRC/bin/tf-cc" "$PREFIX/bin/tf-cc"
ln -sf tf-cc "$PREFIX/bin/tf-cxx"
install -m 644 "$SRC/lib/libtf_fuzzer.a" "$PREFIX/lib/libtf_fuzzer.a"
install -m 644 "$SRC/include/tf_fuzzer.h" "$PREFIX/include/tf_fuzzer.h"

echo "Installed targeted-fuzzing $TAG ($TARGET) to $PREFIX"
echo "Make sure $PREFIX/bin is in your PATH."
