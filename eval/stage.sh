#!/bin/sh
# Host side: export a target repository and targeted-mutation-c at their pinned commits into
# build/eval, where the campaign container reads them. Only `git archive` touches the repositories.
#
#   sh eval/stage.sh <target>...
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
E="$ROOT/build/eval"
TMTC_REPO=${TMTC_REPO:-$HOME/work/targeted-mutation-c}
TMTC_COMMIT=$(. "$ROOT/targets/targeted-mutation-c/target.sh"; echo "$TF_COMMIT")

stage() { # <repo> <commit> <dest> <paths...>
  repo=$1 commit=$2 dest=$3
  shift 3
  if [ -f "$dest/.commit" ] && [ "$(cat "$dest/.commit")" = "$commit" ]; then return; fi
  rm -rf "$dest"
  mkdir -p "$dest"
  git -C "$repo" archive --format=tar "$commit" "$@" | tar -x -C "$dest"
  echo "$commit" >"$dest/.commit"
}

stage "$TMTC_REPO" "$TMTC_COMMIT" "$E/tmt-c/src" src Makefile
for t in "$@"; do
  (
    . "$ROOT/targets/$t/target.sh"
    # shellcheck disable=SC2086
    stage "$TF_REPO" "$TF_COMMIT" "$E/$t/src" $TF_PATHS
  )
  echo "staged $t"
done
