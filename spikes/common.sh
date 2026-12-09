# Shared settings for the feasibility spikes. Source it from a spike script.
#   SPIKE_CC         clang with the libFuzzer runtime (default: Homebrew llvm@22)
#   TMT_RT_SOURCE    TMT-C's installed runtime directory, copied once to build/tmt-rt-snapshot
set -eu

SPIKES_DIR=$(cd "$(dirname "$0")/.." && pwd)
REPO_ROOT=$(cd "$SPIKES_DIR/.." && pwd)
BUILD_ROOT="$REPO_ROOT/build/spikes"
SPIKE_CC=${SPIKE_CC:-/opt/homebrew/opt/llvm@22/bin/clang}
TMT_RT_SOURCE=${TMT_RT_SOURCE:-$HOME/.local/share/targeted-mutation-c/runtime}
TMT_RT_SNAPSHOT="$REPO_ROOT/build/tmt-rt-snapshot"

test -x "$SPIKE_CC" || { echo "missing $SPIKE_CC (set SPIKE_CC)" >&2; exit 1; }
command -v tmt-cc >/dev/null || { echo "tmt-cc not on PATH" >&2; exit 1; }

SDK_FLAGS=""
if [ "$(uname -s)" = Darwin ]; then
  # Homebrew clang may pin an SDK that is not installed.
  SDK_FLAGS="-isysroot $(xcrun --show-sdk-path)"
fi

if [ ! -f "$TMT_RT_SNAPSHOT/tmt_c_rt.h" ]; then
  mkdir -p "$TMT_RT_SNAPSHOT"
  cp "$TMT_RT_SOURCE"/tmt_c_rt.h "$TMT_RT_SOURCE"/tmt_c_rt_core.c "$TMT_RT_SOURCE"/tmt_c_rt.c \
    "$TMT_RT_SOURCE"/pal.h "$TMT_RT_SNAPSHOT"/
fi

# tmt_instrument <project-root> <include-glob> <source> <object> <compiler flags...>
# Compiles one source with TMT-C probes (-c only, so no runtime archive is linked).
tmt_instrument() {
  _root=$1 _glob=$2 _src=$3 _obj=$4
  shift 4
  _work="$BUILD_ROOT/tmt-work/$(basename "$_obj" .o)"
  rm -rf "$_work"
  mkdir -p "$_work"
  printf 'I\t%s\n' "$_glob" >"$_work/targets.tsv"
  (cd "$_root" && env TMT_WORK_DIR="$_work" TMT_PROJECT_ROOT="$_root" TMT_RUNTIME_DIR="$TMT_RT_SNAPSHOT" \
    TMT_TARGETS_FILE="$_work/targets.tsv" TMT_REAL_CC="$SPIKE_CC" tmt-cc "$@" -c "$_src" -o "$_obj")
  # The site table the compile wrote: one SITE2 line per probe, expression text in field NF-1.
  cat "$_work"/objs/*.sites.tsv >"${_obj%.o}.sites.tsv"
}

# site_id_of <sites.tsv> <expression text>
site_id_of() {
  awk -F'\t' -v e="$2" '$1 == "SITE2" && $(NF-1) == e { print $2; exit }' "$1"
}
