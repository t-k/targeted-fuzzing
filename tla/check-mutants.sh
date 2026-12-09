#!/bin/sh
# Each broken variant of TfCampaign must make TLC report a violation; a variant that passes
# means a property is too weak to notice that mistake.
set -eu
cd "$(dirname "$0")"
W=$(mktemp -d "${TMPDIR:-/tmp}/tfcampaign.XXXXXX")
trap 'rm -rf "$W"' EXIT
fail=0
check() { # name, perl substitution
  mkdir -p "$W/$1"
  perl -0pe "$2" TfCampaign.tla >"$W/$1/TfCampaign.tla"
  if cmp -s TfCampaign.tla "$W/$1/TfCampaign.tla"; then echo "BAD VARIANT $1: substitution did not apply"; fail=1; return; fi
  cp TfCampaign.cfg "$W/$1/"
  if (cd "$W/$1" && tla2tools -workers 4 -metadir "$W/$1/states" TfCampaign.tla -config TfCampaign.cfg >log 2>&1); then
    echo "NOT CAUGHT $1"; fail=1
  else
    echo "caught $1: $(grep -m1 -E 'violated|Error:' "$W/$1/log" | cut -c1-110)"
  fi
}
# Resume ignores the output files: a target killed just before the crash is run again.
check recover-ignores-outputs 's/IF out\[t\] = "kill" THEN "killed"\n  ELSE IF out\[t\] = "bug" THEN "original"\n  ELSE //'
# A stall lowers the level in memory only.
check stall-not-journaled 's/\/\\ jlvl. = \[jlvl EXCEPT !\[t\] = @ - 1\]/\/\\ jlvl\x27 = jlvl/'
# Resume restores a running target as running.
check recover-keeps-running 's/ELSE IF jst\[t\] = "running" THEN "queued"\n  //'
# A kill may be written again for a target that already has one.
check write-kill-twice 's/(WriteKill ==\n  \/\\ active \/= None\n  \/\\ prog\[active\] = "infected"\n)  \/\\ out\[active\] = "none"\n/$1/'
# Triage may retire the running target.
check triage-running 's/(Triage\(t\) ==\n  \/\\ st\[t\] = )"queued"/$1st[t]/'
# No fairness for scheduling.
check no-schedule-fairness 's/  \/\\ WF_vars\(\\E t \\in Targets : Schedule\(t\)\)\n//'
# A stalled target at level 0 goes back to the queue instead of retiring.
check stall-forever 's/IF lvl\[t\] > 0/IF lvl[t] >= 0/; s/\[lvl EXCEPT !\[t\] = @ - 1\]/[lvl EXCEPT ![t] = IF @ = 0 THEN 0 ELSE @ - 1]/; s/\[jlvl EXCEPT !\[t\] = @ - 1\]/[jlvl EXCEPT ![t] = IF @ = 0 THEN 0 ELSE @ - 1]/'
exit $fail
