# Benchmark and profiling targets, included by the Makefile.
#
# They scan a corpus you supply; nothing here downloads one. Point
# BENCHMARK_ROOT at a directory of datasets (one subdirectory or file each),
# or BENCHMARK_PATH / ARCHIVE_PATH / PROFILE_PATH at one directly:
#
#     make benchmark BENCHMARK_ROOT=/data/corpora DATASET=npm-sample
#
# Exit codes 1 and 2 mean hostile or suspicious files were found, which is
# expected on a malware corpus; only scan errors (3+) fail a target.

BENCHMARK_ROOT ?=
DATASET        ?= slow
BENCHMARK_PATH ?= $(BENCHMARK_ROOT)/$(DATASET)
# Analysis threads (CLEAVE_RAYON_THREADS); empty uses every core.
SCAN_THREADS   ?=

.PHONY: benchmark profile-slow bench-archive bench-archive-scaling bench-typed \
	bench-typed-extract bench-typed-goal baseline-typed-detection \
	check-typed-detection profile-archive bench-build balanced-benchmark \
	balanced-benchmark-existing sampled-benchmark heap-build heap-benchmark

# $(call need_path,<path>): fail with a hint when a corpus path is missing.
need_path = @[ -e "$(1)" ] || { echo "error: corpus not found: '$(1)' (set BENCHMARK_ROOT; see scripts/bench.mk)" >&2; exit 1; }

benchmark: release
	$(call need_path,$(BENCHMARK_PATH))
	CLEAVE_RAYON_THREADS="$(SCAN_THREADS)" ./$(OUT_DIR)/$(BINARY) -f json "$(BENCHMARK_PATH)" > $(OUT_DIR)/benchmark-$(DATASET).json; \
	status=$$?; [ $$status -le 2 ] || exit $$status

profile-slow:
	$(CARGO) build --profile profiling --bin $(BINARY)
	$(call need_path,$(BENCHMARK_PATH))
	samply record --save-only --duration 20 -o $(OUT_DIR)/$(DATASET)-profile.json.gz -- \
		env CLEAVE_RAYON_THREADS="$(SCAN_THREADS)" CLEAVE_SKIP_YARA_CACHE=0 ./$(CARGO_TARGET)/profiling/$(BINARY) -f json "$(BENCHMARK_PATH)"

# ----- archive-mode benchmark ---------------------------------------------
# An archive scan folds every inner file into one aggregated result, and that
# fold, not per-file analysis, is what makes a large archive expensive. Compare
# an archive (ARCHIVE_DATASET=typed) against the same files extracted as a
# loose tree (typed-extract); typed-4k / typed-16k are file-count subsets for a
# quick edit-measure loop.
ARCHIVE_DATASET ?= typed-4k
ARCHIVE_PATH    ?= $(BENCHMARK_ROOT)/$(ARCHIVE_DATASET)
# Appended to, never truncated: the before/after history is the point.
ARCHIVE_RESULTS ?= $(OUT_DIR)/bench-archive.tsv
# Row label: the commit of the cleave checkout under test when CLEAVE_DIR
# names one (-dirty for uncommitted source edits), else "local".
CLEAVE_DIR      ?=
ARCHIVE_LABEL   ?= $(if $(CLEAVE_DIR),$(shell git -C $(CLEAVE_DIR) rev-parse --short HEAD 2>/dev/null)$(shell git -C $(CLEAVE_DIR) diff --quiet -- src crates 2>/dev/null || echo -dirty),local)
# Best-of-N: contention only adds time, so the minimum is the closest thing to
# an uncontended measurement.
ARCHIVE_RUNS    ?= 3
# Every analysis cache off (a warm cache measures cache hits), compiled YARA
# rules kept (recompiling is noise), and no fetching (the network drifts).
ARCHIVE_ENV = SCAN_NO_ANALYSIS_CACHE=1 CLEAVE_SKIP_CACHE=1 CLEAVE_SKIP_YARA_CACHE=0 SCAN_FOLLOW=none CLEAVE_RAYON_THREADS="$(SCAN_THREADS)"

bench-archive: release ## Time, peak RSS and output size of a scan, best of ARCHIVE_RUNS
	$(call need_path,$(ARCHIVE_PATH))
	@mkdir -p $(OUT_DIR)
	@[ -s "$(ARCHIVE_RESULTS)" ] || printf 'dataset\tlabel\twall_s\tmaxrss_mib\tout_mib\tuser_s\n' > $(ARCHIVE_RESULTS)
	@rm -f $(OUT_DIR)/.bench-archive.runs
	@i=1; while [ $$i -le $(ARCHIVE_RUNS) ]; do \
		printf '  run %d/%d ... ' $$i $(ARCHIVE_RUNS); \
		python3 scripts/timed.py $(OUT_DIR)/.bench-archive.runs \
			env $(ARCHIVE_ENV) \
			./$(OUT_DIR)/$(BINARY) -f json --show all "$(ARCHIVE_PATH)" > $(OUT_DIR)/bench-archive-$(ARCHIVE_DATASET).json; \
		status=$$?; \
		[ $$status -le 2 ] || { echo "scan failed: exit $$status"; exit $$status; }; \
		tail -1 $(OUT_DIR)/.bench-archive.runs | cut -f1 | sed 's/$$/s/'; \
		i=$$((i+1)); \
	done
	@awk -v d='$(ARCHIVE_DATASET)' -v l='$(ARCHIVE_LABEL)' \
		-v o="$$(wc -c < $(OUT_DIR)/bench-archive-$(ARCHIVE_DATASET).json)" \
		-F'\t' 'NR==1||$$1<w{w=$$1;r=$$2;u=$$3} END{printf "%s\t%s\t%.1f\t%.0f\t%.1f\t%.0f\n", d, l, w, r/1024, o/1048576, u}' \
		$(OUT_DIR)/.bench-archive.runs | tee -a $(ARCHIVE_RESULTS)
	@echo "✓ history: $(ARCHIVE_RESULTS)  (column 3 is best-of-$(ARCHIVE_RUNS) wall seconds; lower is better)"

bench-archive-scaling: ## bench-archive across the typed-* subsets, to show how cost grows with file count
	@for d in typed-4k typed-16k; do $(MAKE) --no-print-directory bench-archive ARCHIVE_DATASET=$$d; done
	@column -t $(ARCHIVE_RESULTS)

# The archive parity goal: scanning `typed` as an archive should cost at most
# 5% more wall time than scanning `typed-extract` as loose files, with
# detection unchanged (check-typed-detection).
bench-typed: ## Benchmark the full typed archive (one run; it is the slow case)
	@$(MAKE) --no-print-directory bench-archive ARCHIVE_DATASET=typed ARCHIVE_RUNS=$(or $(RUNS),1)

bench-typed-extract: ## Benchmark the same corpus as loose files (the parity target)
	@$(MAKE) --no-print-directory bench-archive ARCHIVE_DATASET=typed-extract ARCHIVE_RUNS=$(or $(RUNS),2)

bench-typed-goal: ## Judge the newest typed/typed-extract rows against the 5% parity goal
	@awk -F'\t' '$$1=="typed"{t=$$3;tm=$$4} $$1=="typed-extract"{e=$$3;em=$$4} END{ \
		if (!t || !e) { print "bench-typed-goal: need a typed and a typed-extract row in $(ARCHIVE_RESULTS)"; exit 2 }; \
		printf "typed=%.0fs (%.0f MiB)  typed-extract=%.0fs (%.0f MiB)  ratio=%.2fx  goal<=1.05x  %s\n", \
			t, tm, e, em, t/e, (t <= 1.05*e) ? "PASS" : "FAIL"; \
		exit (t <= 1.05*e) ? 0 : 1 }' $(ARCHIVE_RESULTS)

baseline-typed-detection: ## Snapshot current verdicts as the detection baseline
	@for d in typed typed-extract; do \
		[ -s $(OUT_DIR)/bench-archive-$$d.json ] || { echo "run bench-typed / bench-typed-extract first ($$d missing)"; exit 1; }; \
		cp $(OUT_DIR)/bench-archive-$$d.json $(OUT_DIR)/baseline-$$d.json; \
		echo "✓ baseline: $(OUT_DIR)/baseline-$$d.json"; \
	done

check-typed-detection: ## Diff current verdicts against the snapshot (a change is a failure)
	@for d in typed typed-extract; do \
		echo "--- $$d ---"; \
		python3 scripts/detect-diff.py $(OUT_DIR)/baseline-$$d.json $(OUT_DIR)/bench-archive-$$d.json || exit 1; \
	done

profile-archive: ## perf-record an archive-mode scan and print the top symbols (Linux)
	@command -v perf >/dev/null 2>&1 || { echo "Error: perf not installed"; exit 1; }
	$(CARGO) build --profile profiling --bin $(BINARY)
	$(call need_path,$(ARCHIVE_PATH))
	@mkdir -p $(OUT_DIR)
	@# Flat sampling: release builds have no frame pointers, so call graphs
	@# come back empty while costing far more perf.data.
	perf record -F 299 -o $(OUT_DIR)/archive.perf.data -- \
		env $(ARCHIVE_ENV) \
		./$(CARGO_TARGET)/profiling/$(BINARY) -f json --show all "$(ARCHIVE_PATH)" > /dev/null
	@echo "--- top symbols ($(ARCHIVE_DATASET)) ---"
	@perf report -i $(OUT_DIR)/archive.perf.data --stdio --no-children -F overhead,sym 2>/dev/null \
		| grep -E '^ +[0-9]+\.[0-9]+%' | head -30
	@echo "✓ profile: $(OUT_DIR)/archive.perf.data"

# ----- profiling -----------------------------------------------------------
PROFILE_DATASET ?= 200MB
PROFILE_PATH    ?= $(BENCHMARK_ROOT)/$(PROFILE_DATASET)

bench-build: $(OUT_DIR) ## Build the benchmark binary (profiling profile: release + debug symbols)
	$(CARGO) build --profile profiling --bin $(BINARY)
	cp $(CARGO_TARGET)/profiling/$(BINARY) $(OUT_DIR)/$(BINARY).bench
	@if [ "$$(uname)" = "Darwin" ]; then codesign -s - -f $(OUT_DIR)/$(BINARY).bench; fi
	@echo "✓ Benchmark binary: $(OUT_DIR)/$(BINARY).bench"

# Full local analysis, archive members included, with every analysis-result
# cache off (compiled rules kept) and no fetching.
BENCHMARK_RUNS ?= 1
BENCHMARK_BINARY ?= $(OUT_DIR)/$(BINARY).bench
balanced-benchmark: bench-build
balanced-benchmark balanced-benchmark-existing: ## Cache-disabled analysis; -existing reuses BENCHMARK_BINARY
	$(call need_path,$(BENCHMARK_PATH))
	CLEAVE_RAYON_THREADS="$(SCAN_THREADS)" python3 scripts/bench-balanced.py --binary "$(BENCHMARK_BINARY)" \
		--output $(OUT_DIR)/balanced-benchmark --runs $(BENCHMARK_RUNS) $(if $(BENCHMARK_LIMIT),--limit $(BENCHMARK_LIMIT),) \
		"$(BENCHMARK_PATH)"

sampled-benchmark: bench-build ## Benchmark with samply CPU profiling
	@command -v samply >/dev/null 2>&1 || { echo "Error: samply not installed. Run: cargo install samply"; exit 1; }
	$(call need_path,$(PROFILE_PATH))
	$(ARCHIVE_ENV) SCAN_NO_UPDATE_CHECK=1 samply record --save-only -o $(OUT_DIR)/bench.profile.json.gz -- \
		$(OUT_DIR)/$(BINARY).bench --mode balanced -f json $(PROFILE_PATH) \
		>$(OUT_DIR)/bench.out 2>$(OUT_DIR)/bench.err
	@echo "✓ Profile: $(OUT_DIR)/bench.profile.json.gz  Logs: $(OUT_DIR)/bench.err"

heap-build: $(OUT_DIR) ## Build with jemalloc heap profiling support
	$(CARGO) build --profile profiling --features jemalloc-prof --bin $(BINARY)
	cp $(CARGO_TARGET)/profiling/$(BINARY) $(OUT_DIR)/$(BINARY).heap
	@if [ "$$(uname)" = "Darwin" ]; then codesign -s - -f $(OUT_DIR)/$(BINARY).heap; fi
	@echo "✓ Heap-profiling binary: $(OUT_DIR)/$(BINARY).heap"

heap-benchmark: heap-build ## Benchmark with jemalloc heap profiling
	$(call need_path,$(PROFILE_PATH))
	@rm -rf $(OUT_DIR)/heap && mkdir -p $(OUT_DIR)/heap
	CLEAVE_SKIP_CACHE=1 _RJEM_MALLOC_CONF="prof:true,prof_active:true,prof_final:true,lg_prof_interval:28,prof_prefix:$(OUT_DIR)/heap/jeprof" \
		$(OUT_DIR)/$(BINARY).heap -f json $(PROFILE_PATH) \
		>$(OUT_DIR)/bench.out 2>$(OUT_DIR)/bench.err
	@echo "✓ Heap profiles: $(OUT_DIR)/heap/jeprof.*.heap"
	@echo "  Analyze with: jeprof --text $(OUT_DIR)/$(BINARY).heap $(OUT_DIR)/heap/jeprof.*.heap"
