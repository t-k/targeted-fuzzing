#!/bin/sh
# Each broken variant of TfCampaign and TfFork must make TLC report a violation; a variant that
# passes means a property is too weak to notice that mistake.
set -eu
cd "$(dirname "$0")"
W=$(mktemp -d "${TMPDIR:-/tmp}/tfmutants.XXXXXX")
trap 'rm -rf "$W"' EXIT
fail=0

check_model() { # model_base, name, perl substitution
  base=$1
  name=$2
  sub=$3
  mkdir -p "$W/${base}-${name}"
  perl -0pe "$sub" "${base}.tla" >"$W/${base}-${name}/${base}.tla"
  if cmp -s "${base}.tla" "$W/${base}-${name}/${base}.tla"; then
    echo "BAD VARIANT ${base}/${name}: substitution did not apply"
    fail=1
    return
  fi
  cp "${base}.cfg" "$W/${base}-${name}/"
  if (cd "$W/${base}-${name}" && tla2tools -workers 4 -metadir "$W/${base}-${name}/states" "${base}.tla" -config "${base}.cfg" >log 2>&1); then
    echo "NOT CAUGHT ${base}/${name}"
    fail=1
  elif grep -qE 'is violated\.|Temporal properties were violated\.' "$W/${base}-${name}/log"; then
    echo "caught ${base}/${name}: $(grep -m1 -E 'is violated\.|Temporal properties were violated\.' "$W/${base}-${name}/log" | cut -c1-110)"
  else
    echo "TLC ERROR (not a property violation) ${base}/${name}:"
    tail -n 20 "$W/${base}-${name}/log"
    fail=1
  fi
}

# --- TfCampaign broken variants ---
# Resume ignores the output files: a target killed just before the crash is run again.
check_model TfCampaign recover-ignores-outputs 's/IF out\[t\] = "kill" THEN "killed"\n  ELSE IF out\[t\] = "bug" THEN "original"\n  ELSE //'
# A stall lowers the level in memory only.
check_model TfCampaign stall-not-journaled 's/\/\\ jlvl. = \[jlvl EXCEPT !\[t\] = @ - 1\]/\/\\ jlvl\x27 = jlvl/'
# Resume restores a running target as running.
check_model TfCampaign recover-keeps-running 's/ELSE IF jst\[t\] = "running" THEN "queued"\n  //'
# A kill may be written again for a target that already has one.
check_model TfCampaign write-kill-twice 's/(WriteKill ==\n  \/\\ active \/= None\n  \/\\ prog\[active\] = "infected"\n)  \/\\ out\[active\] = "none"\n/$1/'
# Triage may retire the running target.
check_model TfCampaign triage-running 's/(Triage\(t\) ==\n  \/\\ st\[t\] = )"queued"/$1st[t]/'
# No fairness for scheduling.
check_model TfCampaign no-schedule-fairness 's/  \/\\ WF_vars\(\\E t \\in Targets : Schedule\(t\)\)\n//'
# A stalled target at level 0 goes back to the queue instead of retiring.
check_model TfCampaign stall-forever 's/IF lvl\[t\] > 0/IF lvl[t] >= 0/; s/\[lvl EXCEPT !\[t\] = @ - 1\]/[lvl EXCEPT ![t] = IF @ = 0 THEN 0 ELSE @ - 1]/; s/\[jlvl EXCEPT !\[t\] = @ - 1\]/[jlvl EXCEPT ![t] = IF @ = 0 THEN 0 ELSE @ - 1]/'

# --- TfFork broken variants (M3 regression guards) ---
# M3 original bug: exhausting respawns finishes as done_ok (exit 0) instead of done_crash_limit (exit 77).
check_model TfFork exhausted-returns-ok 's/ELSE IF respawnExhausted THEN\n         \/\\ phase\x27 = "done_crash_limit"\n         \/\\ exitCode\x27 = 77\n       //'
# M3 exact bug: exhausting respawns forgets to set respawnExhausted or stopRequested, letting Finish reach done_ok.
check_model TfFork exhausted-forgets-flag 's/\/\\ respawnExhausted\x27 = TRUE\n         \/\\ stopRequested\x27 = TRUE\n         \/\\ UNCHANGED <<sharedCov, stalledRespawns, totalRespawns, ignoreCrashes, badSeedPending, phase, exitCode>>/\/\\ UNCHANGED <<sharedCov, stalledRespawns, totalRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode>>/g'
# Respawn budget ignored: keeps respawning past MaxRespawns.
check_model TfFork respawn-past-limit 's/ELSE IF ~stopRequested \/\\ stalledRespawns < MaxRespawns \/\\ totalRespawns < MaxTotalRespawns THEN/ELSE IF ~stopRequested THEN/g'
# Crash in non-ignore_crashes mode finishes as done_ok.
check_model TfFork crash-returns-ok 's/IF crashes > 0 \/\\ ~ignoreCrashes THEN\n         \/\\ phase\x27 = "done_crash"\n         \/\\ exitCode\x27 = 77\n       ELSE //'
# Bad seed never cleared (single mutation): badSeedPending stays TRUE even after respawn, violating BadSeedResolved / Safety.
check_model TfFork bad-seed-not-skipped 's/\/\\ badSeedPending\x27 = FALSE\n         \/\\ UNCHANGED <<active, sharedCov, stalledRespawns, respawnExhausted, stopRequested, ignoreCrashes, phase, exitCode>>/\/\\ UNCHANGED <<active, sharedCov, stalledRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode>>/'

exit $fail
