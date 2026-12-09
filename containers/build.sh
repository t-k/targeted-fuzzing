#!/bin/sh
# Build the campaign image with Apple Container and record tool versions.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tag=${TF_IMAGE:-targeted-fuzzing-dev:latest}
container build -t "$tag" -f "$here/Containerfile" "$here"
container run --rm "$tag" sh -c 'clang --version | head -1; afl-fuzz -h 2>&1 | head -1; echo "aflpp $(cat /usr/local/share/aflpp-commit)"; node --version'
