#!/bin/sh
# Spike S3: switch mutants of pulsec's lowering.c on and off inside one process (switch harness
# from build.sh). One mutant per sampled probe site: `<`/`<=`/`>`/`>=` get the boundary mutant
# (rule 1), `==`/`!=` the negation (rule 2).
#
#   sh spikes/pulsec/check3.sh [every-nth-site] [jobs]
# Writes build/spikes/check3/results.tsv and prints a summary.
. "$(dirname "$0")/../common.sh"

STEP=${1:-8}
JOBS=${2:-4}
OUT="$BUILD_ROOT/pulsec"
D="$BUILD_ROOT/check3"  # outside $OUT, which build.sh recreates
rm -rf "$D"
mkdir -p "$D"

awk -F'\t' -v step="$STEP" '
  BEGIN { flip[1] = 2; flip[2] = 1; flip[3] = 4; flip[4] = 3; flip[5] = 6; flip[6] = 5 }
  $1 == "SITE2" && $17 == 1 && ($5 in flip) {
    if (n++ % step) next
    rule = ($5 >= 5) ? 2 : 1
    printf "%s\t%d\t%d\t0\tL%s %s\n", $2, rule, flip[$5], $14, $23
  }' "$OUT/lowering.sites.tsv" >"$D/mutants.tsv"
total=$(wc -l <"$D/mutants.tsv" | tr -d ' ')
echo "# mutants: $total (every ${STEP}th eligible site), jobs: $JOBS" >&2

find "$OUT/seeds" -type f -size +0 | LC_ALL=C sort >"$D/seeds.list"
i=0
while [ "$i" -lt "$JOBS" ]; do
  awk -v j="$JOBS" -v i="$i" 'NR % j == i' "$D/mutants.tsv" >"$D/shard.$i.tsv"
  # shellcheck disable=SC2046
  ASAN_OPTIONS=detect_leaks=0 "$OUT/switch" "$D/shard.$i.tsv" $(cat "$D/seeds.list") >"$D/out.$i" 2>"$D/err.$i" &
  i=$((i + 1))
done
wait

cat "$D"/out.* | grep -v '^#' | sort -n >"$D/results.tsv"
grep -h '^# original' "$D"/out.* | sort | uniq -c >&2
awk -F'\t' '
  { n++ }
  $4 != "ok" { crash[$4]++; next }
  { sb += $8 }
  $5 == 0 { unreached++; next }
  $6 == 0 { not_infected++; next }
  $7 == 0 { infected_survived++; next }
  { killed++ }
  END {
    printf "mutants\t%d\nunreached\t%d\nreached_not_infected\t%d\ninfected_not_killed\t%d\nkilled_by_output\t%d\n", n, unreached, not_infected, infected_survived, killed
    for (k in crash) printf "crashed_%s\t%d\n", k, crash[k]
    printf "switch_back_diffs\t%d\n", sb
  }' "$D/results.tsv"
