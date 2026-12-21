SHELL := /bin/sh

# --- Windows bootstrap ------------------------------------------------------
# GNU Make for Windows resolves `/bin/sh` (used for every recipe below, e.g.
# `install`'s POSIX `if`/`then`) by searching PATH for `sh.exe`; a
# fresh shell has no reason to have Git's `usr/bin` (sh, awk, grep, ...) on
# PATH, so that search fails and make silently falls back to cmd.exe, which
# cannot parse this file's recipes -- every one then breaks, with
# "CreateProcess ... failed" or a cmd syntax error as the only clue. Rather
# than requiring a PATH/HOME already set up by hand (a PowerShell-profile
# edit, easy to forget or to make in the wrong profile -- Windows PowerShell
# 5.1 and PowerShell 7 do not share one), find Git for Windows here and put
# its `usr/bin` on PATH ourselves, so `/bin/sh`'s own PATH search succeeds
# and `make` just works from a stock shell. (Leave SHELL itself alone: an
# absolute override here once made a `$(shell ...)` call's own argument
# splitting misbehave -- see the PACKAGE comment below.)
ifeq ($(OS),Windows_NT)
  nullstring :=
  space := $(nullstring) $(nullstring)
  # The two real-world install roots: the admin-installed default, and the
  # per-user one the installer uses without admin rights. `$(wildcard)`
  # splits its argument on whitespace, so the embedded space in "Program
  # Files" must be backslash-escaped for the existence check; the value kept
  # in WIN_GIT_ROOT has the real space back, since SHELL/PATH are plain
  # strings and are never re-split by make.
  WIN_GIT_CAND1_RAW := C:/Program Files/Git
  WIN_GIT_CAND1_ESC := $(subst $(space),\$(space),$(WIN_GIT_CAND1_RAW))
  WIN_GIT_CAND2_RAW := $(subst \,/,$(LOCALAPPDATA))/Programs/Git
  WIN_GIT_CAND2_ESC := $(subst $(space),\$(space),$(WIN_GIT_CAND2_RAW))
  WIN_GIT_ROOT_2 := $(if $(wildcard $(WIN_GIT_CAND2_ESC)/usr/bin/sh.exe),$(WIN_GIT_CAND2_RAW),)
  WIN_GIT_ROOT := $(if $(wildcard $(WIN_GIT_CAND1_ESC)/usr/bin/sh.exe),$(WIN_GIT_CAND1_RAW),$(WIN_GIT_ROOT_2))
  ifeq ($(WIN_GIT_ROOT),)
    $(error Git for Windows not found at "$(WIN_GIT_CAND1_RAW)" or "$(WIN_GIT_CAND2_RAW)" -- install it (https://git-scm.com/download/win), or if it lives elsewhere, add its usr/bin to PATH yourself)
  endif
  export PATH := $(WIN_GIT_ROOT)/usr/bin;$(PATH)
  # `?=` only: an already-set HOME (Git Bash sets its own) is never overridden.
  HOME ?= $(USERPROFILE)
  export HOME
endif

# The CLI command is `atomscan` — the cargo bin, the build artifact, and the
# installed binary all share this name. `scan` is not a safe global command name
# (avast ships its own /usr/bin/scan), so we no longer install one. The product
# name stays "Atomdrift Scan"; only the invocation is `atomscan`.
BINARY = atomscan
# Cargo package name, which is not always the binary name (scan's package is
# `atomdrift-scan` but ships `atomscan`). Read from Cargo.toml so `cut-release`
# passes the right `-p` without a second place to keep in sync.
#
# Windows needs a different invocation: GNU Make's Windows port runs a
# "simple" `$(shell ...)` command through its own naive, double-quote-only
# command-line splitter instead of a real shell, so the single quotes below
# (needed for awk's `-F'"'` and the `{print $2; exit}` script) get shredded
# into separate, garbled arguments -- a harmless but alarming
# "awk: cmd. line:1: = / ^ syntax error" on every invocation. Wrapping the
# whole thing as one double-quoted argument to `sh -c "..."` makes that
# splitter treat it as a single opaque string (it doesn't do variable
# expansion, just quote-grouping), so real Git-Bash `sh` receives the
# original, unmangled script and parses it correctly.
#
# This exact wrapper must stay Windows-only: routed through a *real* shell
# (any actual POSIX system, or `$(shell)` on a non-Windows make) it is wrong
# -- a real shell expands `$2` inside the outer double quotes before the
# inner `sh -c` ever sees it, printing the whole matched line instead of the
# second field.
ifeq ($(OS),Windows_NT)
  PACKAGE := $(shell sh -c "awk -F'\"' '/^name = /{print $$2; exit}' Cargo.toml")
else
  PACKAGE := $(shell awk -F'"' '/^name = /{print $$2; exit}' Cargo.toml)
endif

OUT_DIR = out

# Scrub GNU make's jobserver from cargo's environment. Without this, build
# scripts that spawn their own `make` (e.g. tikv-jemalloc-sys) inherit a
# malformed MAKEFLAGS and fail with "No rule to make target '-j'".
CARGO = env -u MAKEFLAGS -u MAKELEVEL -u MFLAGS cargo

# Cargo's output directory: CARGO_TARGET_DIR when set, else cargo's default
# `target`.
CARGO_TARGET ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)

# `make lint LOCKED=--locked` (CI) refuses a Cargo.lock that would change.
# Empty by default so a local `[patch]` experiment still lints and tests.
LOCKED ?=

.PHONY: all pgo-corpus pgo-train build release release-lto install uninstall check-cargo tarball lint fix test test-unit install-precommit clean cut-release

all: build

build:
	$(CARGO) build

check-cargo:
	@command -v cargo >/dev/null 2>&1 || { \
		echo "Error: cargo not found. Install Rust from https://rustup.rs or your OS package manager."; \
		exit 1; \
	}

# --- Profile-guided optimization ---------------------------------------------
# Optimized builds (`release`, `release-lto`, `bench-build`) can be profile-guided, and are
# not by default: training scans a malware corpus, which a plain
# `make release` or `make install` must never fetch or run on its own. With
# PGO=1 the first optimized build trains a profile (`pgo-train`) and every
# later one reuses it until `make pgo-train` runs again; it cuts CPU and wall
# time by roughly 6-10% with identical findings. The profile must
# come from an instrumented build of the SAME cargo profile it is applied to
# -- a thin-LTO profile applied to a fat-LTO build measured slower than no
# profile at all -- so each cargo profile keeps its own file,
# $(PGO_DIR)/atomscan-<profile>.profdata (untracked: ~100 MB, host-generated).
#
# Training scans the rules repo's testdata, TRAITS_TESTDATA: by default the one
# beside this checkout (../traits), else $(PGO_DIR)/traits,
# which only `make pgo-corpus` creates -- a checkout of atomdrift-project/traits
# at the commit pinned in scripts/pgo-traits.rev, the corpus CI trains on.
# Nothing is ever cloned implicitly. scan's own tests/ are scanned too;
# PGO_TRAIN_PATHS overrides the whole list. Needs rustup's llvm-tools
# (`rustup component add llvm-tools`) for the active toolchain, or
# LLVM_PROFDATA. The training itself is scripts/pgo-train.sh, which the CI
# build workflow runs too, so the two cannot drift.
#
# When training cannot run (no corpus, no llvm-profdata), PGO=1 builds say so
# and proceed unprofiled. rustc prints "no profile data available" for
# functions the training never reached; those warnings are expected and
# harmless.
PGO ?= 0
PGO_DIR ?= build/pgo
TRAITS_TESTDATA ?= $(firstword $(wildcard ../traits/testdata $(PGO_DIR)/traits/testdata))
PGO_TRAIN_PATHS ?= $(TRAITS_TESTDATA) tests
# The cargo profile `pgo-train` instruments (release, release-lto or profiling);
# the optimized targets pass their own.
PGO_PROFILE ?= release
PGO_PROFDATA = $(PGO_DIR)/$(BINARY)-$(PGO_PROFILE).profdata

# $(call pgo_compile,<cargo profile>,<build flags>): with PGO=1, train when
# the profile is missing, then build with that profile when available.
# The checks run in the shell, not in make's
# $(wildcard): a profile written by the training sub-make during this same run
# would be invisible to make's directory cache. The sub-make stays on a recipe
# line of its own: make runs a line that mentions $(MAKE) even under `-n`, so
# sharing that line with the cargo build would turn a dry run into a real one.
# RUSTFLAGS is only set when a profile is applied: even an empty RUSTFLAGS
# makes cargo ignore the target rustflags in .cargo/config.toml. rustc and the
# instrumented binary take native paths, so on Windows the MSYS form from
# `pwd` goes through `cygpath -m`.
define pgo_compile
	@if [ "$(PGO)" != 0 ] && [ ! -f "$(PGO_DIR)/$(BINARY)-$(1).profdata" ]; then \
	  $(MAKE) --no-print-directory pgo-train PGO_PROFILE=$(1) \
	    || echo "$(1): PGO training failed (see above); building without PGO" >&2; \
	fi
	@set -e; prof="$(PGO_DIR)/$(BINARY)-$(1).profdata"; \
	if [ "$(PGO)" != 0 ] && [ -f "$$prof" ]; then \
	  case "$$prof" in /*) abs="$$prof" ;; *) abs="$$(pwd)/$$prof" ;; esac; \
	  if command -v cygpath >/dev/null 2>&1; then abs=$$(cygpath -m "$$abs"); fi; \
	  RUSTFLAGS="$${RUSTFLAGS:+$$RUSTFLAGS }-C profile-use=$$abs"; export RUSTFLAGS; \
	  echo "$(1): PGO enabled ($$prof)"; \
	else \
	  echo "$(1): building without PGO"; \
	fi; \
	$(CARGO) build --profile $(1) $(2)
endef

define pgo_build
	$(call pgo_compile,$(1),--locked)
	cp $(CARGO_TARGET)/$(1)/$(BINARY) $(OUT_DIR)/$(BINARY).new && mv -f $(OUT_DIR)/$(BINARY).new $(OUT_DIR)/$(BINARY)
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		codesign --force --sign - $(OUT_DIR)/$(BINARY); \
	fi
endef

release: check-cargo $(OUT_DIR)
	$(call pgo_build,release)

# Thin LTO + one codegen unit per crate: a few percent faster than the
# default release profile, at about 1.7x its build time. What releases ship.
release-lto: check-cargo $(OUT_DIR)
	$(call pgo_build,release-lto)

# Fetch the pinned PGO training corpus (real malware, only ever scanned) into
# $(PGO_DIR)/traits. Replaces whatever is there, including a partial fetch.
pgo-corpus:
	sh scripts/pgo-corpus.sh "$(PGO_DIR)/traits"

# Regenerate the PGO profile for $(PGO_PROFILE): build it instrumented, scan
# every training path with it (analysis only, fetch off, ~2x slower than an
# optimized scan), merge the counters. Any representative corpus works --
# PGO only needs the hot paths exercised -- but tests/ alone is not one, so
# the default list refuses to run without TRAITS_TESTDATA.
pgo-train: check-cargo
	@if [ -z "$(TRAITS_TESTDATA)" ] && [ "$(origin PGO_TRAIN_PATHS)" = file ]; then \
	  echo "pgo-train: no training corpus. Set TRAITS_TESTDATA to a traits checkout's testdata/," >&2; \
	  echo "  or run 'make pgo-corpus' to fetch the pinned one into $(PGO_DIR)/traits." >&2; \
	  exit 1; \
	fi
	env -u MAKEFLAGS -u MAKELEVEL -u MFLAGS BINARY=$(BINARY) sh scripts/pgo-train.sh -p $(PGO_PROFILE) -o $(PGO_PROFDATA) $(PGO_TRAIN_PATHS)
	@echo "✓ PGO profile: $(PGO_PROFDATA) — '$(PGO_PROFILE)' builds use it until the next pgo-train"

install: release
	@set -e; \
	if echo "$$PATH" | tr ':' '\n' | grep -qx "$$HOME/.cargo/bin" && [ -d "$$HOME/.cargo/bin" ]; then \
		bindir="$$HOME/.cargo/bin"; \
	elif [ -d "$$HOME/bin" ] && [ -w "$$HOME/bin" ]; then \
		bindir="$$HOME/bin"; \
	elif [ -d "$$HOME/.local/bin" ] && [ -w "$$HOME/.local/bin" ]; then \
		bindir="$$HOME/.local/bin"; \
	elif [ -w /usr/local/bin ]; then \
		bindir="/usr/local/bin"; \
	else \
		mkdir -p "$$HOME/.cargo/bin"; \
		bindir="$$HOME/.cargo/bin"; \
	fi; \
	dest="$$bindir/$(BINARY)"; \
	install -m 755 $(OUT_DIR)/$(BINARY) "$$dest.new" && mv -f "$$dest.new" "$$dest"; \
	echo "✓ Installed to $$dest"

# Remove a local `make install`: the `atomscan` binary, plus any stale `scan`/
# `ascan` symlinks left by older installs that still point at `atomscan` — a
# foreign `scan` (avast) or a real `ascan` binary is left untouched.
uninstall:
	@set -e; \
	found=0; \
	for bindir in "$$HOME/.cargo/bin" "$$HOME/bin" "$$HOME/.local/bin" /usr/local/bin; do \
		[ -d "$$bindir" ] || continue; \
		target="$$bindir/$(BINARY)"; \
		{ [ -e "$$target" ] || [ -L "$$target" ]; } || continue; \
		found=1; \
		rm -f "$$target" && echo "✓ Removed $$target"; \
		for alias in scan ascan; do \
			link="$$bindir/$$alias"; \
			if [ -L "$$link" ] && [ "$$(readlink "$$link")" = "$(BINARY)" ]; then \
				rm -f "$$link" && echo "✓ Removed stale $$link -> $(BINARY)"; \
			fi; \
		done; \
	done; \
	[ "$$found" = 1 ] || echo "Nothing to uninstall (no $(BINARY) in known bindirs)"

tarball: release
	tar -czf $(OUT_DIR)/$(BINARY).tgz -C $(OUT_DIR) $(BINARY)
	@echo "Tarball: $(OUT_DIR)/$(BINARY).tgz"

lint:
	$(CARGO) fmt --all --check
	$(CARGO) clippy $(LOCKED) --workspace --all-targets -- -D warnings
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc $(LOCKED) --no-deps --lib --quiet

# Auto-fix what clippy and rustfmt can fix on their own. Run fmt last so it
# tidies any code clippy rewrote. Mirrors what `lint` checks.
fix:
	$(CARGO) clippy --workspace --all-targets --fix --allow-dirty --allow-staged
	$(CARGO) fmt --all

test:
	@set -e; \
	if command -v cargo-nextest >/dev/null 2>&1; then \
		$(CARGO) nextest run $(LOCKED) --workspace; \
		$(CARGO) test $(LOCKED) --doc --quiet; \
	else \
		$(CARGO) test $(LOCKED) --workspace; \
	fi

# Grades the hostile corpus's scan/llm/ fixtures against the live LLM endpoint (needs
# ~/.tok/llm and the corpus; see tests/llm_fixtures.rs). Kept out of
# `make test`, which must never send traffic to our endpoints.
.PHONY: test-llm
test-llm:
	$(CARGO) test --locked --test llm_fixtures -- --ignored --nocapture

.PHONY: test-cli
test-cli:
	$(CARGO) test --locked --test cli_smoke

test-unit:
	@if command -v cargo-nextest >/dev/null 2>&1; then \
		$(CARGO) nextest run --lib; \
	else \
		$(CARGO) test --lib; \
	fi

# Install the pre-commit gate (no local Cargo.toml path overrides + make lint +
# make test). Bypass an individual commit with `git commit --no-verify`.
install-precommit:
	cp scripts/pre-commit "$$(git rev-parse --git-dir)/hooks/pre-commit"
	chmod +x "$$(git rev-parse --git-dir)/hooks/pre-commit"
	@echo "✓ Pre-commit hook installed."

# Cut a release: set the version everywhere it is recorded, prove the result
# builds the way CI will, and commit + tag it as one unit.
#
#     make cut-release VERSION=1.2.3
#
# The version lives in three places that must agree — Cargo.toml, Cargo.lock,
# and the tag — and release.yml rejects the build when any pair disagrees, so
# this checks them in seconds instead of forty minutes into the matrix.
#
# Pushing stays manual on purpose. That is the step that spends an hour of CI
# and publishes artifacts people download, so it gets a human; everything this
# target does is local and revertible with `git reset --hard HEAD~1` plus
# `git tag -d`.
cut-release: ## Bump version + lockfile, verify, commit and tag (VERSION=x.y.z)
	@test -n "$(VERSION)" || { echo "usage: make cut-release VERSION=x.y.z" >&2; exit 1; }
	@printf '%s\n' "$(VERSION)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$$' \
		|| { echo "VERSION must look like 1.2.3 (got '$(VERSION)')" >&2; exit 1; }
	@test -z "$$(git status --porcelain)" \
		|| { echo "working tree is dirty — the tag must capture exactly what was tested:" >&2; \
		     git status --short >&2; exit 1; }
	@if git rev-parse -q --verify "refs/tags/v$(VERSION)" >/dev/null; then \
		echo "tag v$(VERSION) already exists" >&2; exit 1; fi
	@# Rewrite only the first `version =`, which is the one in [package].
	@awk -v v="$(VERSION)" 'BEGIN{d=0} /^version = "/ && !d {print "version = \"" v "\""; d=1; next} {print}' \
		Cargo.toml > Cargo.toml.tmp && mv Cargo.toml.tmp Cargo.toml
	$(CARGO) update -p $(PACKAGE) --offline
	@# The exact gate release.yml applies, minus the hour of linking.
	$(CARGO) check --locked --all-targets
	git add Cargo.toml Cargo.lock
	git commit -m "v$(VERSION)"
	git tag -a "v$(VERSION)" -m "$(BINARY) $(VERSION)"
	@echo
	@echo "tagged v$(VERSION). to release:"
	@echo "    git push origin $$(git rev-parse --abbrev-ref HEAD) && git push origin v$(VERSION)"

clean:
	$(CARGO) clean
	rm -rf $(OUT_DIR)

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

# Benchmark and profiling targets; they need a corpus of your own.
include scripts/bench.mk

# OCI container image targets (melange + apko).
include packaging/oci/oci.mk
