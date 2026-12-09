#!/bin/sh
# Rerun of 2026-12-10 after the first four-target survey hit the sandbox time limit: the two
# targets whose builds failed, then the 198 pulsec mutants left unfinished.
set -u
BUDGET=1800 sh eval/campaign.sh survey targeted-mutation-c fireemu-fstar
MUTANTS=/workspace/results/pulsec/partial-20261210/missing.tsv BUDGET=1800 sh eval/campaign.sh survey pulsec
exit 0
