# Host-side checks. Campaigns run in the sandbox: see eval/README.md.
ifeq ($(origin CC),default)
CC := $(shell if [ -x /usr/bin/clang ]; then echo /usr/bin/clang; else command -v clang || echo cc; fi)
endif
RT := build/eval/tmt-c/src/src/runtime
# The sandbox's clone carries the host's build/, so binaries are kept per platform.
PLAT := $(shell uname -sm | tr ' ' -)
INFECT := build/$(PLAT)/test_infect
FLIP := build/$(PLAT)/test_flip
BANDIT := build/$(PLAT)/test_bandit
PROP := build/$(PLAT)/test_prop
COV_REGIONS := build/$(PLAT)/test_cov_regions
POLICY := build/$(PLAT)/test_policy
LIBFUZZER := build/$(PLAT)/libtf_fuzzer.a
SAN := -std=c11 -g -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all

PREFIX ?= /usr/local
PULSE_EQUIV_DIR ?= $(HOME)/work/pulse-equiv
PGS_DIR ?= $(HOME)/work/proof-guided-sanitizer

.PHONY: test verify-fstar verify-pal verify-pict verify-tla verify-z3 verify-pequiv check-proved-c test-pgs stage-tmtc engine install all

all: verify-fstar verify-pal verify-z3 verify-pict verify-tla check-proved-c engine test

engine: $(LIBFUZZER)

install: $(LIBFUZZER)
	@mkdir -p "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/lib" "$(DESTDIR)$(PREFIX)/include"
	install -m 755 bin/tf-cc bin/tf-cxx "$(DESTDIR)$(PREFIX)/bin/"
	install -m 644 $(LIBFUZZER) "$(DESTDIR)$(PREFIX)/lib/libtf_fuzzer.a"
	install -m 644 engine/tf_fuzzer.h "$(DESTDIR)$(PREFIX)/include/tf_fuzzer.h"

$(LIBFUZZER): engine/tf_fuzzer.c engine/tf_fuzzer.h engine/tf_policy.h engine/tf_simd_cov.h
	@mkdir -p build/$(PLAT)
	pid=$$$$; $(CC) -std=c11 -O3 -g -pthread -Wall -Wextra -Werror -Iengine -c engine/tf_fuzzer.c -o build/$(PLAT)/tf_fuzzer.o.tmp.$$pid && ar rcs $@.tmp.$$pid build/$(PLAT)/tf_fuzzer.o.tmp.$$pid && mv -f build/$(PLAT)/tf_fuzzer.o.tmp.$$pid build/$(PLAT)/tf_fuzzer.o && mv -f $@.tmp.$$pid $@

stage-tmtc:
	@test -f $(RT)/tmt_c_rt.h || sh eval/stage.sh

$(INFECT): test/test_infect.c runtime/tf_rt.c runtime/tf_rt.h runtime/generated/TfInfect.c runtime/generated/TfInfect.h | stage-tmtc
	@mkdir -p build/$(PLAT)
	$(CC) $(SAN) -Iruntime -Iruntime/generated -I$(RT) test/test_infect.c runtime/generated/TfInfect.c runtime/tf_rt.c \
	  $(RT)/tmt_c_rt_core.c -o $@

$(FLIP): test/test_flip.c runtime/tf_rt.c runtime/tf_rt.h runtime/generated/TfInfect.c | stage-tmtc
	@mkdir -p build/$(PLAT)
	$(CC) $(SAN) -Iruntime -Iruntime/generated -I$(RT) test/test_flip.c runtime/generated/TfInfect.c runtime/tf_rt.c \
	  $(RT)/tmt_c_rt_core.c -o $@

$(BANDIT): test/test_bandit.c harness/tf_bandit.c harness/tf_bandit.h
	@mkdir -p build/$(PLAT)
	$(CC) $(SAN) -Iharness test/test_bandit.c harness/tf_bandit.c -o $@

$(PROP): test/test_prop.c runtime/tf_rt.c runtime/tf_rt.h runtime/generated/TfInfect.c | stage-tmtc
	@mkdir -p build/$(PLAT)
	$(CC) $(SAN) -Iruntime -Iruntime/generated -I$(RT) test/test_prop.c runtime/generated/TfInfect.c runtime/tf_rt.c \
	  $(RT)/tmt_c_rt_core.c -o $@

$(COV_REGIONS): test/test_cov_regions.c engine/tf_fuzzer.c engine/tf_fuzzer.h engine/tf_policy.h engine/tf_simd_cov.h
	@mkdir -p build/$(PLAT)
	$(CC) $(SAN) -Wno-unused-function -pthread -Iengine test/test_cov_regions.c -o $@

$(POLICY): test/test_policy.c engine/tf_policy.h
	@mkdir -p build/$(PLAT)
	$(CC) $(SAN) -Iengine test/test_policy.c -o $@

test: $(LIBFUZZER) $(INFECT) $(FLIP) $(BANDIT) $(PROP) $(COV_REGIONS) $(POLICY) | stage-tmtc
	python3 scripts/check-proved-c.py
	python3 -B -m unittest discover -s test -p test_report.py
	python3 -B -m unittest discover -s test -p test_replacement.py
	python3 -B -m unittest discover -s test -p test_b2.py
	python3 -B -m unittest discover -s test -p test_campaign_targeted.py
	./$(INFECT) test/infect.tsv
	./$(FLIP)
	./$(BANDIT) test/bandit.tsv
	./$(PROP)
	./$(COV_REGIONS) test/cov_regions.tsv
	./$(POLICY)
	sh test/test_survey_watchdog.sh
	sh test/test_survey_retry.sh
	sh test/test_survey_timeout_cap.sh
	sh test/test_history.sh
	sh test/test_boundary.sh
	sh test/test_fuzzer.sh
	sh test/test_fuzzer_ops.sh
	sh test/test_fuzzer_advanced.sh
	sh test/test_fuzzer_reliability.sh

verify-pal:
	sh verify/verify-pal.sh

check-proved-c:
	python3 scripts/check-proved-c.py

verify-fstar: stage-tmtc
	sh fstar/verify.sh
	fstar.exe --report_assumes error fstar/TfBandit.fst

verify-z3:
	python3 verify/z3_simd_cov.py

verify-pequiv:
	@test -f "$(PULSE_EQUIV_DIR)/tools/pequiv-suite.py" || { echo "PulseEquiv not found at $(PULSE_EQUIV_DIR) (set PULSE_EQUIV_DIR)" >&2; exit 1; }
	python3 "$(PULSE_EQUIV_DIR)/tools/pequiv-suite.py" verify/pequiv.json \
	  --cache-dir build/pequiv-cache --report build/pequiv-report.json --markdown build/pequiv-summary.md

test-pgs: engine
	PGS_DIR="$(PGS_DIR)" sh test/test_pgs_integration.sh

verify-pict:
	pict test/archive.pict /o:3 /e:test/archive.seed.tsv | cmp -s - test/archive.tsv || { echo "test/archive.tsv is stale" >&2; exit 1; }
	pict-check test/archive.pict test/archive.seed.tsv test/archive.tsv
	pict test/infect.pict /o:3 /e:test/infect.seed.tsv | cmp -s - test/infect.tsv || { echo "test/infect.tsv is stale" >&2; exit 1; }
	pict-check test/infect.pict test/infect.seed.tsv test/infect.tsv
	pict test/report.pict /o:3 /e:test/report.seed.tsv | cmp -s - test/report.tsv || { echo "test/report.tsv is stale" >&2; exit 1; }
	pict-check test/report.pict test/report.seed.tsv test/report.tsv
	pict test/replacement.pict /o:3 /e:test/replacement.seed.tsv | cmp -s - test/replacement.tsv || { echo "test/replacement.tsv is stale" >&2; exit 1; }
	pict-check test/replacement.pict test/replacement.seed.tsv test/replacement.tsv
	pict test/boundary.pict /o:3 /e:test/boundary.seed.tsv | cmp -s - test/boundary.tsv || { echo "test/boundary.tsv is stale" >&2; exit 1; }
	pict-check test/boundary.pict test/boundary.seed.tsv test/boundary.tsv
	pict test/fuzzer.pict /o:3 /e:test/fuzzer.seed.tsv | cmp -s - test/fuzzer.tsv || { echo "test/fuzzer.tsv is stale" >&2; exit 1; }
	pict-check test/fuzzer.pict test/fuzzer.seed.tsv test/fuzzer.tsv
	pict test/fuzzer_ops.pict /o:3 /e:test/fuzzer_ops.seed.tsv | cmp -s - test/fuzzer_ops.tsv || { echo "test/fuzzer_ops.tsv is stale" >&2; exit 1; }
	pict-check test/fuzzer_ops.pict test/fuzzer_ops.seed.tsv test/fuzzer_ops.tsv
	pict test/b2.pict /o:3 /e:test/b2.seed.tsv | cmp -s - test/b2.tsv || { echo "test/b2.tsv is stale" >&2; exit 1; }
	pict-check test/b2.pict test/b2.seed.tsv test/b2.tsv
	pict test/bandit.pict /o:3 /e:test/bandit.seed.tsv | cmp -s - test/bandit.tsv || { echo "test/bandit.tsv is stale" >&2; exit 1; }
	pict-check test/bandit.pict test/bandit.seed.tsv test/bandit.tsv
	pict test/prop_campaign.pict /o:3 /e:test/prop_campaign.seed.tsv | cmp -s - test/prop_campaign.tsv || { echo "test/prop_campaign.tsv is stale" >&2; exit 1; }
	pict-check test/prop_campaign.pict test/prop_campaign.seed.tsv test/prop_campaign.tsv
	pict test/cov_regions.pict /o:3 /e:test/cov_regions.seed.tsv | cmp -s - test/cov_regions.tsv || { echo "test/cov_regions.tsv is stale" >&2; exit 1; }
	pict-check test/cov_regions.pict test/cov_regions.seed.tsv test/cov_regions.tsv
	pict test/campaign_status.pict /o:3 /e:test/campaign_status.seed.tsv | cmp -s - test/campaign_status.tsv || { echo "test/campaign_status.tsv is stale" >&2; exit 1; }
	pict-check test/campaign_status.pict test/campaign_status.seed.tsv test/campaign_status.tsv
	pict test/fuzzer_reliability.pict /o:3 /e:test/fuzzer_reliability.seed.tsv | cmp -s - test/fuzzer_reliability.tsv || { echo "test/fuzzer_reliability.tsv is stale" >&2; exit 1; }
	pict-check test/fuzzer_reliability.pict test/fuzzer_reliability.seed.tsv test/fuzzer_reliability.tsv

# The campaign controller model (docs/design.md 4.8), and broken variants that it must reject.
verify-tla:
	cd tla && tla2tools -workers 2 -metadir $(CURDIR)/build/tla-archive-states Archive.tla -config Archive.cfg | grep -q 'No error has been found'
	cd tla && tla2tools -workers 4 -metadir $(CURDIR)/build/tla-states TfCampaign.tla -config TfCampaign.cfg | grep -q 'No error has been found'
	cd tla && tla2tools -workers 2 -metadir $(CURDIR)/build/tla-boundary-states TfBoundary.tla -config TfBoundary.cfg | grep -q 'No error has been found'
	cd tla && tla2tools -workers 2 -metadir $(CURDIR)/build/tla-fuzzer-states TfFuzzer.tla -config TfFuzzer.cfg | grep -q 'No error has been found'
	cd tla && tla2tools -workers 2 -metadir $(CURDIR)/build/tla-fuzzer-empty-states TfFuzzer.tla -config TfFuzzerEmpty.cfg | grep -q 'No error has been found'
	cd tla && tla2tools -workers 2 -metadir $(CURDIR)/build/tla-minimize-states TfMinimize.tla -config TfMinimize.cfg | grep -q 'No error has been found'
	cd tla && tla2tools -workers 2 -metadir $(CURDIR)/build/tla-fork-states TfFork.tla -config TfFork.cfg | grep -q 'No error has been found'
	cd tla && tla2tools -workers 2 -metadir $(CURDIR)/build/tla-campaign-status-states TfCampaignStatus.tla -config TfCampaignStatus.cfg | grep -q 'No error has been found'
	sh tla/check-mutants.sh
