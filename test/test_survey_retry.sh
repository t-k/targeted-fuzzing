#!/bin/sh
# survey.sh reruns mutants killed only by timeouts, one per job, and stops a rerun that runs past
# RETRY_CAP: that mutant keeps its first-pass row, and the others take their rerun rows. A
# "# truncated" mark stays with the row it belongs to.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/tf-retry.XXXXXX")
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/eval" "$W/targets/fake" "$W/build/eval/fake/out/seeds"
cp "$ROOT/eval/survey.sh" "$W/eval/"
echo 'TF_HARNESSES=h' >"$W/targets/fake/target.sh"
O=$W/build/eval/fake/out
printf 's0\n' >"$O/seeds/h.list"
printf 'a\t1\t1\t1\t0\thangs\nb\t2\t1\t1\t0\tslow host\nc\t3\t1\t1\t0\tkilled by output\n' >"$O/mutants.tsv"
cat >"$O/tf_survey_h" <<'SH'
#!/bin/sh
# First pass (-s): a and b time out (both truncated), c is killed by its output. Rerun: a hangs,
# b survives.
hdr() { printf '# seeds=1 excluded=-\n# id\tsite\trule\top_or_mode\tparam\treached\tinfected\tkilled\toutput\tcrash\ttimeout\tsanitizer\tkills\tlabel\n'; }
case " $* " in
  *" -s 1/"*) hdr; printf 'a\t1\t1\t1\t0\t1\t1\t1\t0\t0\t1\t0\t0\thangs\n# truncated\ta\nb\t2\t1\t1\t0\t1\t1\t1\t0\t0\t1\t0\t0\tslow host\n# truncated\tb\nc\t3\t1\t1\t0\t1\t1\t1\t1\t0\t0\t0\t0\tkilled by output\n' ;;
  *" -s "*) hdr ;;
  *) for a; do case $a in *.tsv) f=$a ;; esac; done; grep -q '^a' "$f" && exec sleep 60
     hdr; printf 'b\t2\t1\t1\t0\t1\t1\t0\t0\t0\t0\t0\t-\tslow host\n' ;;
esac
SH
chmod +x "$O/tf_survey_h"
start=$(date +%s)
(cd "$W" && JOBS=2 SHARDS=2 RETRY_CAP=3 sh eval/survey.sh fake 2>"$W/err") || { echo "FAIL: survey.sh exited $?"; cat "$W/err"; exit 1; }
secs=$(( $(date +%s) - start ))
R=$W/results/fake/survey-h.tsv
fail() { echo "FAIL: $1"; cat "$R" "$W/err"; exit 1; }
[ "$(awk -F'\t' '$1 == "a" { print $8 "/" $11 }' "$R")" = 1/1 ] || fail "a lost its first-pass row"
[ "$(awk -F'\t' '$1 == "b" { print $8 }' "$R")" = 0 ] || fail "b did not take its rerun row"
[ "$(awk -F'\t' '$1 == "c" { print $9 }' "$R")" = 1 ] || fail "c changed"
[ "$(grep -vc '^#' "$R")" = 3 ] || fail "row count"
grep -qE 'exited (124|137)' "$W/err" || fail "the capped rerun was not reported"
[ "$(grep '^# truncated' "$R" | cut -f2 | tr '\n' ' ')" = "a " ] || fail "truncated marks"
grep -q 'truncated after 3 timeouts 1)' "$W/err" || fail "summary"
[ "$secs" -le 20 ] || fail "took $secs s"
echo "test_survey_retry: ok ($secs s)"
