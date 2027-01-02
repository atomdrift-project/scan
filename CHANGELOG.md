# Changelog

Notable changes to Atomdrift Scan (atomscan)

## 3.5.0 (2027-01-01)

### Security

- Compressed tarballs now refuse decompression bombs mid-stream, and deeply nested JSON no longer burns gigabytes.

### Features

- The new experimental `drift` subcommand judges what a release added over the last one, by rule, model, and LLM vote.
- Add `--drift` to judge a package against its previous release; exit codes separate new trouble from old.
- Packages depending on a release withdrawn as malware are now flagged hostile in both scans and drift checks.
- Code embedded in YAML is now analyzed as code, including ConfigMaps, Tekton steps, inline Lambdas, and Nuclei templates.
- PowerShell is recognized under any filename, and `-EncodedCommand` is decoded however it is abbreviated or capitalized.
- Package lookups on `/v1/lookup` now list every file in the release and promote the worst file's verdict.

### Fixes

- Tarballs split into several compressed streams are now read to the end; everything after the first used to go unscanned.
- Compressing a lone file no longer softens its verdict; gzip is not an alibi.
- Resembling well-known software no longer earns leniency on hostile findings; only a verified signature does.
- APKs stuffed with encrypted filler, bogus compression methods, or padded manifests are now read the way Android reads them.
- An LLM that finds a package innocent can no longer talk its hostile dependencies out of their verdict.
- The analysis cache now stays under its size cap; eviction used to lose the race, once by a full terabyte.

### Optimizations

- Release diffs compare already-scanned artifacts in memory and reuse unchanged tarball members instead of reading them twice.
- The model now walks four decision trees at once, and the scores match the old ones bit for bit.
- Identical files shipped in both a wheel and an sdist are analyzed once, not twice.
- Text, CSV, and JSON files over 64 MiB are analyzed by head and tail, while every byte is still hashed.

## 3.4.2 (2026-12-26)

### Fixes

- Files graded benign with suspicious findings now display more consistently.
- Two unreliable tests failed the 3.4.1 release, which shipped without an Apple Silicon build; both are fixed.

## 3.4.1 (2026-12-25)

### Features

- Files changed by one patch are now judged together, so an attack split between them is seen whole.

### Fixes

- Findings on a whole patched file must now rest on added lines; the patch was blamed for the original's code.
- Archives on busy shared hosts were analyzed one member at a time; a 76 second scan now takes 5.5.

### Optimizations

- Directory scans with machine-readable output now read files while rules load, starting about half a second sooner.
- A few dozen stray asterisks in C source could stall a scan for billions of steps; it is linear now.

## 3.4.0 (2026-12-24)

### Features

- Patches and diffs are now taken apart, and each file they change is analyzed in its own language.
- When a patch's original source is in the same package or beside it, the fully patched file is analyzed.
- Commands in `SKILL.md` and other AI agent instructions are now followed, because agents run whatever they read.
- Packages fetched with `npm pack`, npm exec, pip download, pip wheel or gem fetch are now followed too.
- You can now scan a URL or package on your own internal server, simply by naming it.
- Programs with their headers cut off are now recognized as shellcode, by the way their calls share targets.
- JavaScript data flow is now traced through immediately invoked functions, and functions assigned to a `const`.
- The server's `reanalyze=1` parameter demands a new analysis; the old name, force, still works.

### Fixes

- Breaking: server requests with `full=1` now return the report hopper already holds, and analyze only without one.
- Scanning as many files as there are threads, or more, could hang forever; it no longer does.
- A malicious script could pass as benign merely because it sat inside an archive; the graver reading now stands.
- Extracted files kept for upload were never deleted, and could fill a disk; they now go after a day.
- Servers now sweep their caches hourly instead of daily, so a busy one stays near its disk budget.
- A refused download now says why, which is the only clue to what needs changing.

### Optimizations

- Large archives no longer wait on one slow file; the next batch starts while it finishes.
- Large scripts analyzed at the same time now share a memory budget, so app bundles need less RAM.
- Most compressed Apple disk images are now decoded on all cores, instead of leaving 7-Zip to use one.
- Each `.tar.xz` file is now inflated once, instead of up to three times.
- Functions in very large binaries are now found, named and matched on all cores.
- Source code the parser cannot read is given up on early, instead of burning the whole time budget.
- Rule text is freed once the rules are compiled, saving servers about 150 MB.
- The scan cache now holds 262,144 entries instead of 16,384, so it can use the space it is allowed.

## 3.3.0 (2026-12-23)

### Features

- One hostile rule with `conf: 1.0` now blocks files up to 16 KB alone; larger files need corroboration.
- Programs fed to interpreters through shell heredocs, here-strings and pipes are now analyzed in their own language.
- Rules can find text hidden under unknown repeating XOR keys, using `key:` on encoded conditions.
- Strings hidden by rotating, affine, xorshift and indexed XOR routines are now decoded from Windows binaries.
- Base64 text XORed with a single byte is now decoded, whatever the byte.
- JavaScript packed with Dean Edwards' Packer in base 36 or 62 is now unpacked, including inside web pages.
- Web pages written through a rotating substitution alphabet are now decoded, and the scripts inside them analyzed.
- NSIS installers that hide `System::Call` code loaders in a data file no longer get away with it.

### Fixes

- Breaking: an unusable `--llm` endpoint now exits 69 without scanning, instead of 1, which also means hostile.
- Breaking: rules that state no `conf` now default to 0.7, not 1.0; certainty must be claimed explicitly.
- Breaking: imported YARA rules hashing whole files or sections, and inline ones decoding in conditions, no longer run.
- References in Firefox cache entries are no longer followed; the browser already made those downloads.
- The progress estimate follows recent throughput, and a stalled scan now says how long nothing has finished.
- Go ELF binaries with C code linked in now have their functions placed at the right addresses.
- Compiled rules cached by an older engine are no longer reused after an upgrade.

### Optimizations

- Scanning one large file or archive now loads rules and models while reading it, not before.
- A single file named on the command line is read and hashed once, not twice.
- Large ZIP members are inflated ahead of the scan and hashed as they arrive, so analysis starts sooner.
- Large ELF binaries now have their strings, structure and functions read in parallel.
- Go ELF analysis trusts the function table in `pclntab`, instead of rediscovering every function the hard way.
- Raw-content rules now search each file in one pass instead of six.
- Syntax-tree queries now run only when a rule asks; the shared walk cost 5-20% more instructions.
- Models with a million features load faster, because names are checked in order instead of looked up individually.

## 3.2.0 (2026-12-22)

### Security

- A hopper or LLM endpoint could redirect private samples and prompts to another host; such redirects are now refused.
- Many large uploads at once could exhaust `serve` memory; total upload bytes are now capped, and slow uploads cut off.

### Features

- `--llm` now accepts claude, gemini, openai and openrouter, with model, effort, per-provider keys and failover.
- Scans now follow GitHub Actions references by default, as servers already did; use `--follow` to narrow that.
- Multi-arch Wolfi container images bundle rules and models for offline, non-root scans; build them with `make oci`.
- A hardened Kubernetes manifest runs restricted non-root pods with read-only filesystems, network policies and graceful drain.
- Server mode reads its port, bind address and allowed networks from the environment, so cloud platforms need no wrapper scripts.
- `SCAN_SERVER_TOKEN` sets server bearer auth from the environment, and an empty value refuses to start instead of running open.
- `--allow-cidr=private` admits private, CGNAT, link-local and IPv6 ULA peers, and combines with explicit networks.
- Servers now consult OpenHash for unknown and flagged files, as the command line does; `--local` turns that off.
- Commands in crontabs, systemd units and desktop entries are now analyzed as scripts, including inline interpreter code.
- Base64 compressed JavaScript is now unpacked, and encoded blobs hidden in SVG and JSON are reported.

### Fixes

- Breaking: JSON output now names the verdict source `openhash`, not uplink; update anything that parses it.
- Breaking: `--local` only turns off OpenHash; a hopper you configured still receives results.
- Malformed or unreachable hopper addresses now stop a scan before it starts, without echoing any secrets.
- When OpenHash cannot answer, JSON output now says why in a `warning` field.
- `json-full` now analyzes uncached files locally, instead of stopping at a bare OpenHash verdict.
- `serve` loads models and rules before opening its socket, so startup probes never hit an unready server.
- Following references no longer stalls a scan on slow servers: they get 1.5 seconds, and three timeouts in a row pause it for a minute.
- URLs found only in source comments, and links to server-rendered pages like `.jsp`, are no longer downloaded.
- Each file is looked up in the scan cache once, by content alone, instead of up to four times.
- Threads and server workers now obey container CPU limits, instead of sizing themselves to the host.
- `--no-update` no longer demands a token for paid feeds whose rules are already installed.
- `--offline` no longer downloads fallback rules; incompatible compiled rules now fail cleanly.
- Multi-line UTF-16 strings in Windows binaries are kept, and Apple's older 2011 signing CA is trusted.

## 3.1.0 (2026-12-20)

### Security

- A tiny hostile SquashFS image could exhaust memory through `ruzstd` (RUSTSEC-2026-0344); the new decoder enforces limits.

### Features

- Perl finally gets real data-flow tracing, following `%ENV` reads, string interpolation, file handles and loops into dangerous calls.
- Package install hooks that reach a suspicious script, even through imports, are now flagged.
- GitHub Actions steps that run a suspicious script with secrets in the environment are now flagged.
- Binary analysis now recovers constant arguments at library calls, so `setsockopt` abuse is no longer anonymous.
- A human reviewer's description now leads the card and the JSON `reason`, outranking whatever the local model imagined.
- `GET /healthz` says whether the server is ready without needing a token; the peer address check still applies.
- Web pages scanned by URL are followed four levels deep, including frames and scripts fetched by XHR.
- Pages that load a script Cloudflare blocks as malware, or hide an iOS-version-keyed frame, are now hostile.

### Fixes

- Typosquat checks match again, and now know the 1,000 most used npm and PyPI packages, not under 100.
- Inline interpreter code is now extracted when other options precede `-e`, or when it spans several lines.
- Nuitka 4 programs are now unpacked, and bundles that fail to unpack are reported as partly analyzed.
- Linux initrds are unpacked past their first archive, so the compressed main initramfs is no longer skipped.
- Duplicate payloads fetched by several packages could stall a scan for 180 seconds; idle waiters now give up quickly.
- Perl hiding C or Python inside `Inline`, HTML::Mason or Template Toolkit is now analyzed in its own language.
- CPAN distributions are recognized even with missing or ancient metadata, and `META.json` dependencies are now listed.
- GitHub release assets and source archives are uploaded under their release or repository, not an expiring link.
- URLs that refuse the scanner are fetched once more as a browser; exploit kits answer only their targets.
- Hostility percentages now follow exact Bayes: 80% at the hostile cutoff, 11% at the suspicious ceiling.

### Optimizations

- The `tract` ONNX runtime is gone, replaced by a small native tree evaluator and dozens fewer dependencies to trust.
- Directory scans build raw-content regex sets on demand, saving 360 MB that was never read.
- Model feature names are stored once instead of copied per route, saving about 9 MB for each.
- Comment-ignoring and sibling AST queries now start only where they can match, not at every node.
- The heaviest archive members are analyzed first, so one large file no longer holds up the end of a scan.
- Queue jobs over 1 GiB get their own thread pool on machines with 32 or more cores.
- Archive-heavy folder scans give each archive its own worker lane, so one no longer waits behind another.

## 3.0.0 (2026-12-16)

### Features

- Atomdrift OpenHash integration for opensource threat-feed ingestion (disable with `--local`)
- Support for human-reviewed `dual-use` verdicts
- Rizin integration is gone; reverse-engineering binaries is now handled by `binform`
- Terminal display is now much cooler looking.
- URL hunting now inspects nested archives, decoded layers, pastebin droppers, and malicious GGUF chat templates.
- API: Dropped legacy non-v1 endpoints, the `worker` subcommand, old single-file models, and the ATOMDRIFT_ env vars are gone.
- `--fpr N` replaces --level, scoring false positives per 100 million files on a continuous log-odds curve.

### Security

- LLM source rows carry a gutter so hostile samples cannot spoof analyzer annotations.
- HTTP response bodies are size-capped; a hostile endpoint could exhaust memory before.
- API: breaking: `--allow-local-paths` always requires a token
- API: Uploaded bytes are keyed by digest alone; unchecked `?purl=` parameters let callers poison caches under trusted names.
- API: Corpus refusals and mismatched digests now answer `unavailable`, because failing open breaks every gate.
- API: Mixed locators on `/v1/lookup` earn a 409; pairing a digest with a PURL previously mislabelled answers.
- API: Submitted URLs carrying credentials and discovered URLs targeting NAT64, 6to4, or `0.0.0.0/8` addresses are refused.

### Fixes

- Cold YARA initialization now warms off the `rayon` pool before batch fetches, eliminating a work-stealing deadlock.
- Fetch commands redirecting stdout or omitting a scheme now download properly, falling back from HTTPS to `http://`.
- Directory walks now scan `.git` hooks, config, and .github/, and exit 3 whenever any path cannot be read.
- breaking: the suspicious band ends at 32 times the `--fpr` budget instead of 100, so fewer files cry wolf.
- Collector filenames are scrubbed to `collected-sample` before LLM grading, because a filename is not evidence.
- Cached replays preserve the run's graded verdict so repeat scans under `--fpr` stop flipping exit codes.
- Server connections cap at 1,024 with 30-second header timeouts, and overloaded servers return `429` instead of queuing forever.

### Optimizations

- Known-good files matching the NSRL Modern allowlist skip local analysis and `Uplink` lookups completely.
- Uplink and hopper verdicts survive rule updates and cache up to 30 days; clean verdicts stand indefinitely.
- Scans compile `YARA` and regex indexes lazily for encountered file types, cutting startup CPU by half a second.
- Duplicate files and identical fetched payloads analyze once per run, and directory walks start largest files first.
- Releases build with thin `LTO` and profile-guided optimization, matching fat LTO speed without a 23 GB compiler.
- `tree-sitter` allocates through jemalloc or mimalloc, keeping C parser memory budgeted and returned like Rust's.

## 3.0.0-rc.5 (2026-12-15)

### Features

- Decisions move to schema 4 with `ingested_at`, recording when the bytes were first received.
- breaking: reference findings shorten to `intel/ref/` and refs use dep, cmd and url; old spellings are still accepted.
- Stored `refs` keep undeclared fetched payloads and record the downloaded sha256 on every fetched edge, not just URLs.
- Direct package and URL scans now fetch artifacts up to 2 GiB; large ML wheels no longer bounce.
- `update-rules` returns as a hidden alias for rules update, because breaking existing scripts served nobody.
- URL hunting now inspects nested archives, decoded layers, fetched dependencies, and programmatic HTTP clients paired with execution sinks.
- Files with clear dropper intent now follow staged `.txt` payloads on pastebin and raw-content hosts.

### Fixes

- Cached replays keep the run's graded verdict, so repeat scans under `--fpr` stop flipping exit codes.
- `--format tiny` and interpret always analyze locally, because Uplink answers carry no payload to render.
- Collector and antivirus filenames are scrubbed to `collected-sample` before LLM grading; a filename is not evidence.
- Non-executable binaries without line numbers, like PDFs, render as hex windows for the LLM instead of garbled text.
- LLM payloads now prioritize suspicious files and identified apps ahead of bundled libraries.
- Explicit downloaders and redirects now claim URL fetch slots before incidental strings, dispatched in budget-sized batches.
- GitHub and GitLab `/blob/` HTML pages are skipped unless raw is requested; viewer markup is not a payload.
- URL deduplication drops fragments, normalizes hosts, and remembers redirect targets so payloads stop refetching themselves.
- Cache cleanup now accepts directories group-writable by `wheel` or root instead of refusing to sweep them.

### Optimizations

- Uplink and hopper answers survive rules updates and cache for the sample's known age, up to 30 days.
- Clean verdicts from hopper or Uplink stand at any age, skipping downloads and re-analysis for benign dependencies.
- Versionless dependencies that resolve to an immutable release are prechecked before downloading their archive.
- Identical fetched payloads landing multiple times in one batch are analyzed once, not once per reference.
- Member URL hunting opens each archive once instead of re-decompressing it for every flagged file.
- Daemon cache sweeps run hourly instead of every six hours, reclaiming blob cache disk space sooner.

## 3.0.0-rc.4 (2026-12-10)

### Features

- breaking: `--fpr N` replaces --level; a budget counts false positives per 100 million benign files.
- Presets -0 through -9 halve or double the model's recommended budget per step; omitting one means `-5`.
- The v1 API takes a `level` preset or an exact fpr budget per request; conflicting selectors earn a 400.
- Answers carry `cutoff`, the model's recommended budget, and likelihood, the chance of hostility at a 1-in-1,000 base rate.
- Version 28 model bundles score on a continuous log-odds curve; older bundles keep their grid.
- The chosen budget grades only the answer; the analysis, its `json-full` report and its upload stay untouched.
- Rules or models that fail to load are quietly updated once, unless `--no-update` or --offline forbids it.
- Cards answered by Uplink show the file type, claimed identity and signature, read from the bytes on disk.

### Fixes

- breaking: the suspicious band ends at 32 times the budget instead of 100, so fewer files cry wolf.
- Downloads commanded from JSP, ASPX, Java or PHP string literals are followed like any `curl` on a shell line.
- Downloads saved with curl's `--remote-name` or PowerShell's -OutFile:path are recognized as payload fetches.
- A stored verdict is graded against its own model's recommendation, not whatever bundle this machine has installed.
- Cleared files contested by hostile rules carry a suspicious `fires_at`, so clients rescoring answers cannot clear them.

## 3.0.0-rc.3 (2026-12-08)

### Features

- `/v1/analyze` accepts a source URL with uploaded bytes and files it in hopper; refusing it lost provenance.
- Upload source URLs may be http, https, ftp, scp, sftp or `tcp`; credentials are refused.
- LLM prompts and tiny output call signatures valid, unverified, invalid, tampered, compromised or `signed+outside-validity`; vagueness helped nobody.
- An untrustworthy signer's name is marked `claimed:`, because anyone can type a vendor's name into a certificate.
- LLM prompts and tiny output list binary structural oddities, such as checksum mismatches, under `anomalies`.
- Version 27 model specs load, adding package member shapes to the ordinary feature layout.

### Fixes

- Reviewed test-fixture archives no longer convict the package holding them; their contents keep their own verdicts.
- Stock prompt-injection phrases in defensive blocklists are withheld from the LLM; a filter is not an attack.
- Bare directory URLs cut from templated shell downloads are no longer treated as payload downloads.
- Carved payloads that no container lists are not uploaded; hopper was getting parentless orphans.
- A card for a package known only from its registry now names the file that cited it.

## 3.0.0-rc.2 (2026-12-03)

### Security

- HTTP response bodies are read under a size cap; a hostile endpoint could exhaust memory before.
- breaking: `--allow-local-paths` requires a token and Unix; tunnels delivered remote callers over loopback, unauthenticated.
- Uploaded bytes are named by digest alone; an unchecked `?purl=` let callers poison caches under reputable names.
- Re-analysis of uploaded bytes under a harmless filename no longer files a lower verdict over a graver one.
- A corpus refusal, or a record for other bytes, answers `unavailable`; gates were failing open.
- LLM source rows carry a gutter, so sample text cannot pose as the analyzer's annotations.

### Features

- Uplink reviews arrive as `label`: good, bad or dual-use, and a person's ruling outranks both analyses.
- breaking: a reviewed dual-use file is its own verdict: shown, exit 2, never a `block`.
- breaking: decisions carry `schema` 3; findings name file, offset and line, and own_fires_at and feed are gone.
- Terminal cards show each rule beneath the source lines it matched, with base64 decoded beside them.
- Cards say who signed a binary, and `unsigned` when the format carries signatures and it has none.
- breaking: `serve` exits when rules cannot be refreshed; pass --no-update to run on installed ones.
- `DEBUG_HTTP=1` logs every HTTP exchange: method, URL, bytes, latency and status.
- breaking: `update-rules`, --upload and the package and pkgs aliases are gone.
- Releases ship SLSA level 3 provenance and third-party license notices; pre-releases are never marked Latest.

### Fixes

- Directory walks scan `.git` hooks and config; the whole directory was skipped before.
- Fetch exceptions match one host, never its subdomains; a stranger's `github.io` page went unfetched.
- A registry-metadata stand-in's verdict is never posted under the real content's digest.
- Uplink flags older than 90 days are re-analyzed here; reviews and known-good vouches do not age.
- PyPI `environment_marker` qualifiers are dropped, and a package is no longer its own dependency.
- Escape sequences and bidi overrides in sample names print escaped, never dropped or obeyed.
- breaking: a scan whose stdout closes early exits 141, not 0, unless a verdict decides.
- Upload staging is capped at 2 GiB; a slow hopper could fill the disk.
- LLM calls wait a bounded time for a slot, and `reasoning_content` is never read as a grade.

### Optimizations

- Known-good walked files are never analyzed or sent to Uplink, however recently written.
- Uplink lookups go eight at a time while the rest of the tree is analyzed.
- Uplink answers are kept two hours per key; a repeat scan asks nothing.
- A scan compiles YARA only for the file types it meets, not every set.
- Copies of one file are analyzed once, even with `SCAN_NO_ANALYSIS_CACHE=1`.
- Walked files start largest first at any tree size; big binaries no longer finish alone.

## 3.0.0-rc.1 (2026-11-30)

### Security

- A `/v1/lookup` pairing a digest with a PURL or URL was answered by one and labelled as the other.

### Features

- breaking: a request names its artifact one way; mixing sha256, purl and url is a 409 `multiple_locators`.
- breaking: more than 50 lookups, or a second url, is a 413 `too_many_packages`, not a 400.

### Fixes

- Published npm packages no longer inherit dependency verdicts from bundled development lockfiles.
- PURLs carrying raw control characters or bidi overrides are refused, not logged and echoed in a response header.

## 3.0.0-beta.5 (2026-11-29)

### Features

- breaking: `serve --hopper` names only the primary; replicas move to --hopper-replica, asked only when the primary is silent.
- Uplink answers under your traits or newer replace analysis; any other may raise the local verdict, never lower it.
- Threat-feed citations in an Uplink answer raise the local verdict one step, or two when ML already sits near hostile.
- A run that files to a hopper analyzes every file itself and uploads only its own verdict.
- `atomscan rules` updates, lists, prints, packs and unpacks rules; update-rules remains as a hidden alias.
- Model chat templates that fetch and run code, or post secrets or chats to a URL, now block alone.
- JSON verdicts carry the full `traits_version`, its commit time and feed, so readers know which rules judged.
- Cards open the LLM line with `AI disagrees:` when its grade and the verdict fall on opposite sides of benign.
- Dependencies render as one-line branches, worst first, and the banner names what raised the verdict, like `via 2 dependencies`.
- Cards hide whole-file trivia like entropy and member counts; benign cards list only findings disagreeing with the verdict.

### Fixes

- Purl lookups and the corpus precheck ask the primary, never a lagging replica that reports a fresh verdict absent.
- An Uplink verdict analyzed recently under older or open-source rules no longer overrides analysis under your newer ones.
- Same-rules checks compare the full traits commit, not its first five characters.
- A long-running server names the rules it runs now, not the ones it started with.

### Optimizations

- Judging a single download no longer builds every file type's regex set up front, saving about 0.5 s of CPU.
- Each hopper list picks its answering address once at startup, so an unreachable LAN address costs one timeout total.
- An LLM endpoint shedding load with 408, 429 or 503 is probed again after 10 s, not 60 s.

## 3.0.0-beta.4 (2026-11-27)

### Features

- breaking: `atomscan login` replaces the feed subcommand, and --feed now defaults to auto, the best your plan opens.
- breaking: `--local` replaces --uplink and its upload mode; no Uplink, hopper, or off-machine LLM sees your files.
- breaking: the environment variables are now SCAN_FEED, SCAN_LOCAL and `SCAN_TOKEN`; the ATOMDRIFT_ names are gone.
- Large benign packages are no longer withheld from the LLM, because that is exactly where compromised releases hide.
- The LLM sees bare line-and-category annotations beside source, so it reads the code instead of parroting our descriptions.
- JSON verdicts carry `llm_admission`, recording what the LLM gate decided even when no LLM ran.
- Workers without an LLM store the pending pass in hopper, so another host finishes it without reanalyzing.
- serve forwards the `Atomdrift-Origin` header, so hopper records who really asked for each upload, not the last relay.
- serve sends hopper writes to the first address that answers as primary, so a LAN path beats the tunnel.
- serve's completion log now splits classify time into fetch, model, LLM, render and upload phases.

### Fixes

- A half-installed or mismatched model bundle is now reinstalled once, instead of failing every scan until someone notices.
- A rate-limited registry drew 7,600 refusals a day from repeat lookups; misses are now remembered briefly.
- Relabelled same-SHA copies mangled Windows paths and quotes in JSON output; they are escaped properly now.
- One crafted file may now trigger 32 uncached fetches, not 100, and the overflow is recorded, never dropped.
- Confidence percents now follow one log-scale curve, so a level reads the same whatever deploy level scanned it.
- One platform's failed build no longer blocks a release; the rest ship and stragglers are added later.

### Optimizations

- Releases use thin LTO with PGO: as fast as fat LTO, without a 23 GB compiler process.
- tree-sitter now allocates through jemalloc or mimalloc, so its memory is budgeted and returned like everything else.
- The LLM payload drops column numbers and caps rows at 200 columns, without losing a single fixture grade.

## 3.0.0-beta.3 (2026-11-23)

### Features

- `atomscan feed` lists and switches rule feeds: oss-delayed, supporter, or zero-day.
- breaking: the rule feed moved from --uplink to `--feed`, and from ATOMDRIFT_UPLINK to ATOMDRIFT_FEED.
- breaking: --analyze is now `--uplink` (true, false or always), and hash lookups no longer need an account.
- breaking: the /_/health, /_/info, /_/stats, /_/reload and /_/update server routes are gone.
- `--offline` makes no network connection at all, whatever other flags and environment variables say.
- Rescanning the same bytes replays the earlier answer instead of analyzing again, even under another file name.
- Experimental `--follow-depth` sets how many levels of references to follow; scans default to one, serve to two.
- A few reviewed traits now convict hostile on their own, without waiting for the model to agree.
- VS Code extensions whose hard dependencies or VSIX downloads vanished from the gallery now count as evidence.
- Uplink verdicts get a full terminal card marked ⚡, so nobody mistakes them for local analysis.
- Uplink now second-guesses flagged files, but its verdict stands only when reached under traits no older than ours.
- LLM prompts are capped at 96 KiB, and a truncated prompt is never allowed to soften the verdict.
- The LLM now grades like a defender who found the sample on an endpoint, and stops calling vendor telemetry exfiltration.

### Fixes

- ML alone flagged clean projects like Kubernetes; a credible benign LLM read now clears them when cleave finds nothing suspicious.
- A package citing its own release, as GitHub Actions repos do, no longer lists itself as a dependency.
- GitHub workflow `run:` steps, analyzed as shell, slipped the CI exemption and fetched their downloads; no more.
- Scan went chasing `github.com/username/repo` out of READMEs; placeholder and unexpanded URLs are dropped now.
- The terminal stopped listing dependency coverage gaps, which said nothing about whether the scanned file is safe.
- Zero-byte files were sent through the model on their filename alone; they keep their static verdict now.
- JSON output dropped cross-file composite findings, sometimes the only hostile evidence; they are kept now.
- Hopper writes went to read replicas first, earning refusals or extra hops; they go to the primary.
- Hopper refuses anonymous clients, so scan now announces itself with a proper `User-Agent`.
- Built-in VS Code extensions like vscode.git no longer count as pulled from the gallery.
- Older model bundles no longer spray warnings; one hint says how many routes lack newer features.
- `atomscan validate` had an empty baseline corpus on Windows; it now checks stock System32 tools.

### Optimizations

- The model now loads alongside the rules, cutting roughly 60 ms from every one-shot scan.
- Scans of a few named files build regex indexes lazily, saving about half a second of CPU.
- Specialist models share the general model's feature tables instead of each building a private copy.
- Import scans stop at the first hop, and unchanged archive members reuse the model's earlier scores.
- Dependencies are graded alongside the root file instead of after it.
- Known-good files and releases are re-analyzed only within an hour of being written or published, not for days.

## 3.0.0-beta.2 (2026-11-13)

### Features

- `--format json` now prints the same decision the server returns, one line per file.
- `--format json-full` prints the entire v8 result, exactly what hopper receives.
- `/v1/analyze?full=1` returns the full result, always analyzes, and keeps nothing.
- breaking: the ml/raw envelope is gone, so read `fires_at` and adjust your parsers.
- breaking: hopper routes moved to /v1, and old hopper will not talk to this, so upgrade both.

### Fixes

- cancellation never reached dependency fetching, so work ran to the deadline; it stops now.

### Optimizations

- whale slots were capped at 8 regardless of cores, leaving big machines idle; the cap is gone.

## 3.0.0-beta.1 (2026-11-09)

### Security

- Stop vouching for git tags, snapshots and young PyPI releases by name; check the digest they serve now.
- Refuse submitted URLs carrying credentials, which were logged, listed in requests and stored in provenance.
- Scan `.github/`, `.gitlab-ci.yml`, `.gitmodules` and other `.git`-prefixed names in directory scans; only a `.git` directory is skipped.
- Fail a directory scan (exit 3) when part of the tree cannot be read, instead of reporting it clean.
- Ignore a hopper or Uplink answer that names bytes other than the ones asked about or uploaded.
- Reuse a hopper verdict on `/v1` refresh only when it was classified, matching the dependency precheck.

### Features

- Connect to Atomdrift Uplink with `--uplink` for zero-hour rules, remote verdicts and a hosted LLM endpoint.
- Choose where artifacts are judged with `--analyze`: auto, local or remote.
- Install the NSRL Modern allowlist, which skips known files only when no adverse match exists.
- Support v23 azoth models, adding keyword, ID and decoded-context features.
- Follow browser PAC configuration URLs found in archives as code dependencies.
- Show dependency attention counts and unfetched URLs in triage output, even when reports are dropped.
- Keep static suspicious and hostile findings visible when the model grades a file benign.
- Grade a saved interpret render with an LLM through `render --llm`.
- Show collector capture records only when suspicious or hostile with `--enable-sidecar`.
- Exit with code 130 when interrupted before every file was analyzed.
- Resolve dependencies on members of explicit Yarn workspaces to their local source instead of a same-named registry package.
- Apply the known-good/known-bad filters to `sys` scans, as `ps` and path scans already did.
- Breaking: remove the worker subcommand; pull-based workers now live in postdoc.
- Breaking: read burton filter format 3 and manifest schema 2, fetched from `bloom/v3/` and `nsrl/modern/v2/`; earlier builds keep reading `bloom/v2/` and `nsrl/modern/v1/`.
- Breaking: remove the legacy analyze, analyze-path, analyze-purl, lookup and status endpoints; use the v1 API.
- Breaking: replace --allowed-dirs with a repeatable `--allow-local-paths`, refused off loopback without CIDR and token.
- Breaking: drop the hopper token environment variables; hopper tokens come from `~/.tok/hopper`, LLM keys from `SCAN_LLM_KEY` or `~/.tok`.
- Breaking: remove flags `--model-dir`, `--traits-dir`, `--threshold-hostile`, `--threshold-suspicious`, `--interpret`, `--llm-key`, `--llm-min-level` and `--llm-min-prob` (and their `--interpret-min-*` aliases), `--llm-benign-notable-cap`, `--llm-timeout`, `--rizin-timeout-secs`, `--rizin-retry-timeout-secs`, `--registry-ttl`, `--fetch` and `--fetch-depth` (use `--follow`/`--follow-depth`), every other `--fetch-*` flag, `serve --idle-worker-slots`, `update-rules --check`/`--models-only` and `validate --skip-traits`.
- Breaking: remove the rizin integration; binary reverse engineering uses binform.
- Breaking: load only routed model bundles at feature ABI 20 or newer; older single-file bundles, calibrators and `evaluation.json` are no longer read, and a bundle without thresholds fails to load instead of falling back to fixed ones.
- Breaking: fetch models, bloom and NSRL filters from `updates.atomdrift.org/scan/` and the release notice from `atomdrift.org/updates/scan.toml`; installed models are recorded in `.scan-models.toml`, so they download once more after upgrading.
- Breaking: refuse analyses past the concurrency limit with 429 instead of queuing them.

### Fixes

- Time out request headers after 30 seconds and cap the server at 1,024 connections.
- Treat DNS and transport failures as retryable outages, not as verdicts about the package.
- Pair `uv.lock` and `pdm.lock` with a co-located `pyproject.toml`, as `poetry.lock` already was.
- Refuse to follow discovered URLs whose host is a NAT64, 6to4 or `0.0.0.0/8` form of a private address.
- Decode every percent escape in npm package names.
- Keep the package type of fetched downloads in model input, even when cached by digest.
- Score every route a file type's policy names, matching the reference model scores.
- Invalidate cached verdicts when cleave's compact report schema changes.
- Warn and disable explanations when a bundle's SHAP file is unusable, instead of failing the scan or server startup.
- Read an out-of-range criticality in a stored report as no signal instead of hostile.
- Let corroborated hostile traits raise a model-suspicious verdict to hostile, as they already raised a model-benign one.
- Analyze large direct uploads on the dedicated whale lanes, answering 429 when every slot is busy, as URL and PURL fetches already did.

### Optimizations

- Keep registry documents compressed, and compact them once registry analysis finishes.
- Spool upload overflow to temporary files instead of pausing analysis or holding reports in memory.
- Extract keyword features without per-word allocations.
- Build CI release binaries with profile-guided optimization from a shared training script.
- Size the analysis pool at 1.5 threads per physical core on large SMT hosts.

### Packaging

- Ship `LICENSE` and `THIRD_PARTY_LICENSES` in every release archive.
- Breaking: stop publishing 32-bit ARM (`arm`/`armv7-unknown-linux-musleabihf`) and Solaris binaries. Neither builds today: stng requires a 64-bit target, and wasmtime does not build on Solaris.

## 2.13.0 (2026-10-17)

### Security

- Downloaded dependencies require current-rule analysis unless a local report or matching-analyzer corpus verdict is available.
- Local and untracked rule changes now invalidate cached verdicts, including rules installed without Git metadata.
- Untrusted upload rejection bodies are truncated and flattened before logging.

### Features

- Added experimental `render` command for saved reports, with terminal, tiny, and interpretation output.
- Added unstable daemon-support library interfaces for Postdoc integration.
- Updated Cleave to 3.0.0-beta.2.

### Fixes

- `update-rules` now honors `--model-dir`.
- FreeBSD worker freeze and resume operations now report an error when the worker has exited.
- Removed server `--extract-dir` support.
- Disabled OpenBSD and NetBSD release builds pending compatible Rust toolchains.

### Optimizations

- Cache versioning reuses Cleave's memoized rule-content and analyzer-build fingerprint.
- Experimental wire-report inference avoids rendering and compact-report copies; shared analyses are summarized once.

## 2.12.1 (2026-10-10)

### Fixes

- Escape control and bidi characters in terminal output, preventing ANSI verdict rewriting.
- Reject submitted URLs containing raw control characters.
- Time out uploads that stall for 30 seconds, and cap `/analyze-purl` bodies at 64 KiB.
- Fall back to local corpus lookups instead of a panic-prone client without timeouts.
- Give daemon blocking threads the analysis-pool stack size to prevent stack-overflow aborts.
- Abort on null allocations in tree-sitter allocator shims.
- Redact `--llm-key` in logs, and warn about hopper tokens sent over plaintext HTTP.
- Refuse bloom filters older than the installed one unless `--force` is given.
- Key the dependency cache by content SHA plus filename.
- Skip the corpus precheck for unpinned, ranged or dist-tag PURLs, which are now fetched.
- Cap registry resolution at 5,000 per manifest and backlog at 10,000 per root.
- Make HTML redirect tag scanning linear, fixing a quadratic DoS.
- Stop LLM interpretation from lowering scores of files cleave flagged hostile.
- Size-check re-extracted bytes in archive member hunts, defeating duplicate-name smuggling.
- Fetch Debian, Red Hat, openSUSE, GNU and Fedora references instead of dropping them.

### Features

- Add the `references.unavailable_command_count` metric for commands whose artifact returns 404/410.
- Archive member hunts now trigger on autoinstall and runner-bridge findings, with a 16 MiB limit.

### Optimizations

- Drop oci-client, jsonwebtoken and their transitive crates from the build, via the fletch update.

## 2.12.0 (2026-10-09)

### Features

- Fetches remote URLs found inside archive members, including images alongside stego-loader evidence.
- Follows `irm|iex`, `curl|sh` and `wget -O` droppers, sending the matching User-Agent.
- Output is plain and grep-friendly when piped or when `NO_COLOR` is set.

### Fixes

- Workers size their memory from cgroup-v2 limits instead of total host memory.
- The open-file limit is raised at startup, fixing EMFILE errors under systemd.
- The first Ctrl-C during `scan sys` now actually cancels the scan.
- Broken pipes on stdout now exit cleanly.
- Busy cores are counted as logical cores, so hyperthreaded hosts stay in routing.
- Fixed a grandchild-process race when suspending workers, and restored companion-worker mode.
- `--interpret` no longer reveals grader paths or withheld conclusion IDs.
- Streamed `/v1` failures now give a reason: `unretrievable` or `too_large`.

### Optimizations

- Removed the eager regex prewarm from scan startup.
- Model scoring caches its logistic kernel and avoids allocating on each prediction.

## 2.11.0 (2026-09-14)

### Features

- Go dependency edges reconcile through filefacts' module/workspace context.
- Cargo/Python manifests refined by co-located lockfile and registry resolution.
- Fetch worklist ordered by execution priority: build deps and proc-macros first, dev deps last.
- Quiet members with analysis gaps are retained in compact output.
- See https://github.com/atomdrift-project/cleave/releases/tag/v2.11.0 for inherited changes.

### Fixes

- References carrying `version_requirement` are no longer superseded by another package's pin.
- LLM gate prefixes updated for renamed trait hierarchies.

### Optimizations

- wasmtime/cranelift at `opt-level = 2` and `test = false` on binaries.

## 2.10.0 (2026-09-10)

### API Features

- `?full=1` on the analyze endpoints returns the complete report instead of the verdict object.
- `?refresh=1` replaces a standing local verdict and re-indexes/re-uploads the fresh result.
- Analysis artifacts are staged and uploaded durably to hopper when an uploader is configured.

### CLI features

- Terminal output for nested hostile archives renders each package's top trait findings inline.
- Dependency progress streams state each distinct row once instead of repeating.

### Optimizations

- Dependency fetches consult the corpus first.
- The scan→hopper upload protocol was simplified.

## 2.9.0 (2026-09-08)

### End-user impacting

- Default severity level is now 25, down from 50, and comes from the model bundle.
- The `--fetch` flag is now `--follow`, with `--follow-depth` controlling chained hops (compatibility alias preserved).
- The suspicious ceiling is a flat 3000 instead of 4 × level, so raising `-l` moves only the hostile line.

### Features

- New `/v1/lookup` takes batched queries and a caller-supplied FP budget, returning allow, block, unanalyzed, or unavailable.
- New `/v1/analyze` streams NDJSON progress and accepts `force=1` and a per-request follow policy.
- `GET /lookup` and `GET /status` answer without analyzing, even while the model is still loading.
- New `POST /analyze-purl` resolves the package and its registry provenance server-side.
- `--llm` takes a failover chain so you grade locally and fall back to a billed endpoint only on refusal.
- Added `--llm openrouter` with `openrouter/auto` routing, and no model is hardcoded anywhere.
- Bearer tokens are read from files under `~/.tok/`, never from argv or the environment.
- `--token-file` requires a bearer token on every route but `/_/health`, and loopback is not exempt.
- Added Cloudflare tunnel support plus `make deploy` for systemd, FreeBSD, and Bastille jails.
- Every request emits one structured access-log line with per-phase timings.
- Dependencies are skipped against hopper's shared corpus and not rescanned for 30 days.
- Windows gains mimalloc, physical-core sizing, safe extraction, and symlink handling.
- Warns when the host malloc is a debug build.

### Fixes

- Fixed two panics on multi-byte UTF-8 that killed the whole analysis.
- `/analyze` can now be forced past a cached verdict after an engine upgrade.
- Fixed OpenRouter auto-routes, orphaned LLM permits, and request gating.
- The interpret circuit breaker now probes with one caller after cooldown instead of all of them.
- Unretrievable artifacts are now distinct from server errors.
- Bytes carrying a mismatched or unverifiable pin are scanned instead of dropped.
- Fixed the default bind identity, hopper registry uploads, the upload API, and replica failover.
- Uploads no longer queue before a verdict exists, which had raced hopper's claim queue.

### Optimizations

- PGO in `make release` cuts 8% of wall time and 11% of CPU with identical output.
- Each payload gets a private thread pool sized by load, taking a 128-PURL sweep from 200s to 53s and p90 from 5.3s to 1.8s.
- Large archives take a bounded slot instead of oversubscribing the host.
- Idle pull-worker threads run at lower priority so background work never costs request latency.
- LLM admission adds a size veto and separate background concurrency, halving benign calls with no verdict changes.
- Worker latency is now a decayed percentile rather than a mean, so old incidents stop steering routing.
- Concurrent identical analyses collapse into a single run.
- Bloom filters moved to the burton crate with an LRU cache on the lookup path.

## 2.7.2 (2026-08-14)

### LLM interpretation

- No model name is hardcoded anymore. Qwen/Qwen3.6-27B was baked in as a last-resort default.
- If the endpoint lists nothing (or is unreachable) and no `--llm-model` is pinned, the scan fails up front with a clear message.
- Docs (`README.md`, `docs/INTEGRATION.md`) now describe discovery and recommend Qwen/Qwen3.8-27B rather than implying it's required.

### Release engineering

- Release matrix split into fast (native, Windows, cross — ~30 min) and slow (emulated/VM platforms — up to 75 min) waves.
- Publish logic extracted into a reusable publish-assets composite action shared by both waves.
- Windows ARM64 dropped from the default matrix.
- 32-bit ARM musl targets link `-lgcc` for the jemalloc intrinsics musl doesn't carry.

### Dependencies

- Picks up cleave 2.7.2 — including the Windows build fix and the content-hashed YARA rule fingerprint.
- Updated filefacts, fletch, stng 1.8.0 → 1.9.0, libredox 0.1.19 → 0.1.20.

## 2.7.1 (2026-08-14)

- Updated cleave engine and other dependencies.
- New exit code 4: the YARA rule set is incomplete or corrupt.

## 2.7.0 (2026-08-14)

### Better verdicts

- Every embedded file now gets graded — the old 100-member cap silently skipped deep archive entries, so a hostile file at index 347 never elevated its parent. It does now.
- Registry findings (e.g. security-withdrawn packages) are applied to fetched dependencies before grading, so a pulled npm package flagged by the registry shows that finding in its own report — not just the parent's.
- Duplicate dependency fetches reduced: a versionless purl is skipped when a lockfile-pinned version of the same package is present.

### Encrypted archives

- New repeatable `--zip-password` flag, plumbed through CLI, server, and workers. Passwords are redacted from logs and recorded command lines.

### LLM interpretation (`--interpret`)

- Any non-benign verdict now reaches the LLM — previously a container elevated to hostile by a member could ship uninterpreted if its raw probability was low.
- Prompts capped at the 2 riskiest dependency subjects, worst-first. Fixes 1.2 MB prompts (Kibana: 257 subjects) being rejected outright with a 400.
- 4xx error bodies are preserved, so a bad model name or over-budget prompt is diagnosable instead of a bare "400 Bad Request".

### Terminal output

- Containers with multiple notable packages render per-package cards, ranked worst-first, with an "N hostile · N suspicious · N clean inside" summary. Cards show the top 6 members plus anything referenced by a finding; the rest collapse to "+N quieter files".
- Dependency-tree rows show which manifest declared them (archive-relative path, e.g. `demo.zip/…/package.json`).
- Single-file scans get a spinner with elapsed time and the member currently being analyzed.

### Under the hood

- GitHub Actions workflows now tracked as CI dependencies.
- jemalloc allocator and its config unified in one place (config shared from cleave).

## 2.6.0 (2026-08-10)

### Fetch

- New `ci` kind: `--fetch ci` follows GitHub Actions dependencies (and implies `deps`).
- Workflow-declared references are skipped unless `ci` is on — they used to ride along with `deps`.
- Fetched artifact filenames are sanitized; a redirect picks the final URL segment, so `%2f`, RTL overrides, and control characters were attacker-reachable.
- A manifest declaring a hostile dependency carries `fetch/dependency-verdict`, rolled up to every containing archive.
- Listed-but-unanalyzed members report `risk: -1`, so silence isn't read as clean.

### Interpret

- ML decides, the LLM steers: at most one severity step, and at most 33% of the distance to the bound it argues for.
- Crossing into hostile also requires ML to already sit within one steer — that boundary spends the deploy level's FP budget. Suspicious stays ungated.
- A clearing verdict is distrusted when the render addresses the grader rather than a human, and marked `inject: true`.

### Correctness

- The cache key omitted the model bundle, so a model update reused the old namespace and every seen file kept the previous bundle's verdict.
- Admission budgets were `usize`, so a 10 GiB archive estimate saturated at 4 GiB on 32-bit targets.
- `validate` reports a log-odds margin; fixed-decimal probabilities can't express decisions at either end.

### Faster

- Featurizing reads the typed compact report directly, skipping a JSON DOM that ran multi-GB for a few-hundred-MB report.
- tree-sitter allocates through jemalloc — it was retaining ~0.8 GB invisible to every budget.

### Output

- Verdict stamp leads the headline — HOSTILE 100%, fixed-width so verdicts line up down a listing.
- LLM interpretation gets its own ✨ line instead of a dim trailer.
- Identity line carries the full SHA-256 and a bloom glyph: 🧬, 🚩 known-bad, 🏴 conflicted.

### Supply chain

- Releases ship a Sigstore bundle beside `SHA256SUMS` — keyless GitHub OIDC, verifiable with plain cosign.
- macOS binaries are Developer ID signed and notarized.

### Platforms

- New targets: armv7 and arm musleabihf, loongarch64-musl.
- Compatibility probes against published binaries: OpenIndiana, Tribblix, GhostBSD, openEuler, BlissOS.
- Haiku and GNU/Hurd build probes, opt-in — both Tier 3, no rustup toolchain.
- FreeBSD/arm64 shelved: 8h+ under TCG, needs hardware acceleration.
- `brew install atomdrift-project/tap/scan`; installer moved to its own repo, Wolfi packaging removed.

## 2.5.0 (2026-08-04)

### Fetch targeting

- Discovered URLs are filtered before the network phase.
- Only the newest version of a package in a dependency tree is fetched.
- Go pseudo-versions are dated from the version string, so the age gate rejects old modules with no round trip.
- Worker mode drops the age gate entirely.

### Provenance

- Registry metadata travels with the sample, so a hopper-sourced scan reasons over the same facts a live fetch would — no refetch.
- `--interpret` is organized per package, provenance before traits.
- `--hopper` works on url/pkg (or `SCAN_HOPPER`).

### Faster

- Registry records skip YARA — nothing targets canonical JSON we serialized ourselves.
- Registry lookups and dependency hops now run concurrently.
- Plain JSON scans skip the per-dependency model pass and other surfaces nothing reads.
- Worker startup indexing is threaded and logs progress.

### Output

- Stored reports keep only member nodes someone will read again: ~77% fewer nodes, ~56% fewer bytes.
- A file that fails to scan emits an error line instead of silently producing no record.

### Platforms

- FreeBSD: `MALLOC_CONF=background_thread:true` permanently breaks libc jemalloc init.
- New targets: DragonFlyBSD, NetBSD, illumos/OmniOS, Solaris 11.4.

## 2.4.0 (2026-07-25)

### Dependency scanning

- Fetching on by default (`--fetch=all`); every fetched dependency gets its own verdict, not a slice of its parent's.
- Worker mode scans all resolvable dependencies; interactive scans stay gated to fresh releases — now including correctly-dated Go pseudo-versions.

### Correctness

- Never posts a verdict it didn't compute — an unreached dependency no longer gets an invented "benign" that would bless a bad package.

### Scale & speed

- Files up to 16 GiB (streamed — a 16 GiB sample scans on an 8 GiB host).
- Lockfile-heavy scans faster: registry JSON no longer YARA-scanned (~20s saved on 851 records).
- Worker count back to physical (non-E) cores — better throughput on hybrid CPUs.

### LLM (optional)

- Legacy `--interpret` flag was renamed to `--llm`.
- Now auto-picks the largest model served.

### Project

- Rust 1.94, moved to GitHub, dependency updates.

## 2.3.0 (2026-07-11)

### Features

- `--format=interpret`: print the LLM prompt locally; no LLM call. Works with `scan` and `ps`.
- `SCAN_FORMAT` env var sets default output format.
- `SCAN_NO_ANALYSIS_CACHE=1` disables all analysis caches.
- Reports record provenance: registry sidecars, fetch URLs, embedded file id/sha256.
- Machine formats now emit all files; `--show` only filters the terminal view.

### Fixes

- Trait floor read the wrong JSON key and never fired on current cleave reports.
- Crit-5 traits now escalate a benign model verdict to hostile, not suspicious.
- Benign archive members no longer inherit their container's hostile verdict.
- Hostile transitive dependencies now surface at the archive root, not just the manifest.
- Unparseable PURLs no longer produce bloom-filter keys.
- All PURL spellings normalize to one canonical form.
- FreeBSD worker stop no longer hangs or orphans the scanning child.

### Optimizations

- 30-60 MB lower peak RSS via jemalloc arena cap.
- 800 MB less retained worker memory: dependency reports kept as text, not parsed trees.
- Capped uploader sha set; prune stale cache versions.
- Worker shutdown drain: 60s to 15s.

## 2.2.1 (2026-07-07)

- Performance improvements: fixed intermittent purl/url hangs.
- New `--registry-map FILE` flag.

## 2.2.0 (2026-07-05)

### Features

- Bloom-filter matching — scans consult bloom filters before doing work: known-good & known-bad, known-good samples are skipped by default. Tune with `--mode`: fast (bloom only), balanced (default), or slow (always full scan).
- Dependency fetching by default — interactive scans fetch and scan a sample's declared dependencies and install-command packages.
- Renamed CLI to atomscan (avoids clashing with avast's scan); `fs`→`path`, `pkg`→`purl` (old names aliased).
- New `purl` subcommand: `purl npm/left-pad@1.3.0` scans a package straight from its PURL.
- New `url` subcommand to scan a remote URL.
- Adaptive `--interpret` templates.
- Auto-refreshes rules/models when stale (`--no-update` to disable); `--hopper` upload in server mode; `--show=all` keeps all archive members.
- Handles registry records, provenance, and local references, including offline registry maps.

### Fixes

- Recalibrated thresholds (hostile L25, suspicious L3000); confident-but-opaque ML "hostile" held at suspicious, not cleared.
- Fixed bloom bucket loading, progress-bar glitches, FreeBSD build, and tar.gz extraction.
- Removed obsolete flags (`--slow-rule-ms`, `--models-repo`, `--no-update-check`).

### Performance

- Caches fetched-dependency analysis by content hash, skipping repeat disassembly across scans.
- Parallel dependency fetching and scanning.

## 2.1.2 (2026-06-22)

- Sync with cleave 2.1.2, which allows building under Rust 1.94 again.
- interpret: use `/` instead of `!!` in paths to avoid confusing the LLM.

## 2.1.0 (2026-06-22)

### Highlights for operators

- Experimental `--fetch` feature to fetch and scan remote dependencies.
- New `pkg` and `url` subcommands to scan remote samples directly.
- Hopper upload — `--hopper`/`--upload` pushes refreshed scan data upstream.
- Faster scans — dropped tract (CPU hotspot) for a leaner model engine; parallelized `ps` and specialist startup; dynamic admission sizing.
- v8 model migration — more reliable model releases, models pulled via git, per-file typing.
- Leaner output — slimmer JSON payloads from workers.
- Broader worker support — added SUSE, Void, and Fedora (on top of illumos, FreeBSD, Arch, etc).
- cleave v2.1.0, which has its own changelog: https://codeberg.org/atomdrift/cleave/releases/tag/v2.1.0

## 2.0.0 (2026-06-13)

### Since the last official release — v1.2.1

- Now generally available, running ONNX-only inference (pure Rust, no XGBoost/LightGBM) on the new azoth model.
- Rethought severity — scored as false positives per 100M files instead of a 1–9 scale; "suspicious" is now a bounded middle ground.
- LLM interpretation and tiny output, on top of a new analysis engine (cleave 2.0 / filefacts).
- Signed model and trait updates delivered as compressed bundles, replacing the old git-based updater.
- Steadier under load — memory-aware scheduling, smallest-job-first ordering, and larger thread stacks that fix archive crashes.
- Much deeper diagnostics — crash dumps, worker census, thread dumps, breadcrumbs.
- Rebrand — litmus is now Atomdrift Scan.

### Since 2.0.0-rc.5

- LLM second opinion — a new `--interpret` mode sends tricky samples to a local LLM for a verdict and one-line reason, then blends it with the ML score. Fails silently if the model is unreachable.
- Smarter job ordering — the worker now runs the smallest job first instead of first-in-first-out, so quick scans stop waiting behind slow archives.
- Better diagnostics — worker census, thread dumps, crash dumps, and tracing breadcrumbs for debugging stuck or aborted scans.
- New output — `--format=tiny` for LLM context; cleaner, more readable v7 JSON.
- Internal cleanup — core scan engine refactored and admission control simplified.

## 2.0.0-rc.5 (2026-06-08)

### Features

- Added R2-backed model updates with sha256 verification, staged load validation, atomic install, and update/check support.
- Added signed model publishing via compat-tested `.tar.zst` bundles for azoth.
- Updated to cleave 2.0.0-rc.5, filefacts 0.9.5, and stng 1.6.0 for newer package, PE/CLR, archive, and string signals.
- Added crash-time in-flight analysis dumps to identify likely files behind stack-overflow aborts.
- Added trait-floor escalation: confident high-severity cleave findings can raise a model-benign verdict to suspicious.
- Added severity-fraction aggregate features for sparse high-risk finding clusters.

### Performance

- Replaced git-based model and trait updates with compressed R2 bundles.
- Removed old git updater code and rollback paths; model bundles are validated before going live.
- Model publishing now reuses cleave's manifest generator with cached compatibility validation.

### Bugfixes

- Suspicious verdicts are now capped at level 20000, preventing very loose grid hits from becoming suspicious.
- Raised max CLI severity level to 25000 while keeping suspicious bounded.
- Preserves rare anti-analysis metrics like AST depth capping for model features.
- Validation output now reports level and decision threshold, making model failures easier to triage.
- Removed a temporary benign-sample validation waiver so validation reflects current model behavior.

## 2.0.0-rc.4 (2026-06-07)

### Severity levels & verdicts

- Severity levels are now expressed as false positives per 100M benign files (default L50); the old 1–9 scale is gone.
- Each model bundle ships its own default level; `-l` still overrides.
- Every file reports `l`: the strictest level at which it fires.
- "Suspicious" now means a file fires above the hostile budget but within the calibrated grid — no separate calibration.
- Output shows the matched level and raw route scores; calibrated percentages were dropped (they saturate to 1.0).

### Models

- ONNX is now the only model format; LightGBM and XGBoost loaders removed.
- `validate` fails bundles with feature-layout drift instead of silently scoring zeros; features are matched by name, so reordered specs can't misalign.
- Archive routing treats tar.gz as tar, matching training labels.
- New `validate --skip-traits` checks a model independently of trait updates.

### Worker

- Memory-aware admission: large archives run one at a time instead of co-residing and exhausting RAM.
- Analyses share one thread pool with larger stacks, fixing overflows under concurrent deep archives.
- Oversized results post the verdict without the raw report rather than losing the analysis.
- New heartbeat API reports liveness, load, queue depth, and throughput even while busy.
- Native FreeBSD deploy support; correct CPU detection on illumos/Solaris.
- `bench_hopper`: a local mock server for benchmarking the worker end to end.

### Other

- Daily zero-telemetry update check; a hosted manifest also pins the matching models ref.
- `scan` accepts files and directories together in one run.
- Dependency updates.

## 2.0.0-rc.3 (2026-05-28)

### Features

- The big change is feature extraction. litmus now computes the full set of fields the latest azoth model wants.
- The ML JSON output is now unambiguous. Schema v=5 replaces the old `oclass`/`oprob` and threshold pair with a single self-consistent decision.

### Fixes

- Repaired the json→model plumbing: reading the `ff`/`m`/`ms` fields out of filefacts had broken.
- `scan.rs` lost ~350 lines in the process; same behavior, less machinery.

### Operational

- The `WORKERS` knob is honored across all worker scripts (alpine, bastille, debian, macos, omnios, openbsd), with better update logging.
- `scan-no-deadlock` now emits logs so a hang is diagnosable.

## 2.0.0-rc.2 (2026-05-26)

### Behavior changes

- Traits-dir override uses the new cleave API instead of the `CLEAVE_TRAITS_DIR` env var.

### Build & deps

- Default release profile = thin LTO + `codegen-units = 16`.
- Edition bumped to Rust 2024, version → 2.0.0-rc.2.
- Removed local-dev `[patch]` overrides that pointed cleave and filefacts at sibling worktrees.
- Updated deps.

### Internal

- Bump Rust API to 2024.

## 2.0.0-rc.1 (2026-05-25)

### Breaking

- General availability: beta warning removed.
- Default model bundle moved from litmus-models to azoth.
- Worker `--nice` default 10 → 18.
- Linux worker `MEMORY_MAX` default 32G → 80%.

### Models & inference

- ONNX backend via tract-onnx (pure-Rust, no FFI). When present, `.onnx` is preferred over `.txt`/`.json`: ~50% smaller, 3–5× faster load, 5–11× faster inference.
- Blended-route policies: `route_policies.json` gains a blend severity (`sigmoid(intercept + Σ wᵢ · logit(pᵢ)) ≥ threshold`) alongside per-route OR rules.
- Model-load anomalies now log at error level so deploy verification catches them.

### Public API (Rust library)

- New `litmus::Analyzer`: reusable bundle of model + features + SHAP + config, with `scan_bytes` / `scan_path` and chainable threshold/slow-rule/heuristic setters.
- New free function `scan::scan_bytes` for in-memory payloads.
- New `ScanResult::top_traits(n)`, ranked by criticality × confidence with family dedup.
- `TopFinding` gained a `conf` field.

### Build & ops

- Release profile: `lto = "fat"`, `codegen-units = 1`.
- Git network timeout unified at 10 min (server outer: 21 min); fixes spurious timeouts on large pulls.
- illumos worker uses disk-backed `/var/litmus/tmp` instead of swap-backed `/tmp`.

### Packaging

- Wolfi/apko OCI pipeline under `packaging/wolfi/` (melange + apko + cosign; Lima VM on macOS). `make wolfi`, `make docker-publish`.
- cleave-tuna integration: `make bench-build`, `sampled-benchmark`, `heap-build`, `heap-benchmark`, `tuna`, `tuna-once`.

### Docs

- New `docs/INTEGRATION.md`, `docs/JSON.md`, `docs/SERVER_API.md`, `docs/WORKERS.md`.
- README rewritten around GA framing and azoth.

## 1.2.1 (2026-05-13)

### Features

- Workers now report litmus version, traits version, RSS, load, and available tools when polling Hopper.
- Worker resources refresh every 10 minutes instead of hourly.
- Model discovery now accepts multi-seed bundles that only provide `models/seed_*.{txt,json}`.
- OmniOS worker install improvements.

### Bugfixes

- Model repo mismatch or incomplete model bundles now fail with explicit instructions instead of deleting/recloning after a delay.
- Multi-seed ensemble layout detection no longer requires a legacy top-level model file.
- OmniOS setup only installs IPS/pkgsrc build prerequisites when a source build is actually needed.

## 1.2.0 (2026-05-10)

### Features

- Support for Azoth ensemble bundles — `general/` plus optional `filegroups/<name>/` and `filetypes/<name>/` specialists, routed per file from a top-level `config.json`.
- Multi-seed model averaging — `models/seed_NN.{txt,json}` collapse to a mean prediction; K=1 stays byte-identical to the old path.
- Per-route isotonic calibrators map raw probabilities to calibrated ones at load.
- LightGBM backend alongside XGBoost, picked by file extension.
- Tiered severity-prefixed n-gram vocabularies (`tierbi:`, `tiertri:`).
- Disable RSS throttling using `--max-rss-gb=-1` (for systemd-supervised workers).
- OmniOS/illumos worker — SMF manifest, `/opt` install, gmake in jails, rizin via `LD_LIBRARY_PATH`.
- Cleave 1.2 — Kotlin tree-sitter; validate runs with YARA/radare2/UPX off.

### Bugfixes

- Calibrator hardening — reject NaN/Inf, require strictly-ascending x, monotone y in [0, 1], re-validate the calibrated thresholds.
- Score mismatch fixed — feature vector ordering now matches training.
- Worker hints "peer did not speak TLS; try http://" on `InvalidContentType` instead of dumping a TLS error.
- Poll failures log URL, error chain, elapsed, backoff, consecutive errors, body excerpt.
- Git failures fall through stderr → stdout → exit code instead of going silent.
- `validate` miscategorizations are warnings, not fatal; output shows the active traits dir.
- Specialist load failures log the full error chain, not just the top message.

## 1.1.0 (2026-04-28)

### Features

- New worker mode — pulls jobs from a hopper queue for distributed scanning.
- New `validate` subcommand — checks rules + model and re-scans known-benign samples.
- New `tools` subcommand and `--extract-dir` for writing archive members to disk.
- Gzip-style sensitivity flags `-1` through `-9` (default `-5`).
- Criticality upgrade-heuristic auto-promotes ML verdicts when cleave findings disagree (`--upgrade-heuristic`).
- Server: new `/analyze-path` and `/_/info` endpoints; `--allow-cidr` ACLs; per-request `--timeout-secs`.
- v16 feature plumbing: name-based feature specs, metric/crit/ATT&CK/MBC n-gram vocabularies.
- `version --format=json`.

### Performance

- Prefetch cleave shared resources at startup to avoid rayon-init YARA deadlock.
- Stack size raised to 32–64 MB to prevent archive-extraction panics.
- jemalloc tuned to aggressively return freed pages.
- Default nice 10 to play well with co-tenant processes.
- Simpler more scalable rayon pooling; `MIN_THREADS_PER_SLOT=4`.

### Bugfixes

- Cooperative 10-minute cancellation that signals cleave to abort slow YARA rules.
- Safe TTY/theme detection that doesn't block on unattended stderr.
- Git pulls bounded by 60s inner / 150s outer timeouts; auto-revert on failed rule update.
- Aggressive rizin subprocess kill on exit.
- v16 feature-parity fixes: missing aggregate features, `score:density` computation, boolean metric handling.
- Resign macOS binary to avoid SIGKILL after install.
- Linux `make install` works around "text file busy".

## 1.0.0 (2026-03-26)

### Features

- Upgraded to the v15 model/feature pipeline, with stronger aggregate risk signals and a new stealth-oriented structural signal.
- Thresholds now come from the model bundle by default, with config and CLI overrides still supported.

### Bugfixes

- Fixed threshold handling across CLI, process scans, and server mode so classification uses model settings consistently.
- Added stricter model compatibility checks and clearer failures for incomplete or mismatched model bundles.

### Performance

- Improved server startup by warming model, SHAP, and YARA resources in parallel.
- Added bounded analysis concurrency and reduced first-request latency.

## 0.5.0 (2026-03-23)

### New Features

- Multi-path scanning — `litmus scan` accepts multiple paths in one invocation.
- Archive unpacking — Embedded files in archives are classified individually; the parent's score is elevated if an inner file scores higher.
- Feature spec v14 — 12 new finding-density signals, multi-file aggregation, and multi-hot file type encoding.
- jemalloc — Default allocator on Unix (except FreeBSD/DragonFly) for better performance.
- Progress bar for `ps` scans — Same spinner/ETA as file scans.
- `make install` — Auto-detects the best bin directory.

### Bug Fixes

- Server no longer exits on sustained memory pressure — keeps running, rejects requests until RSS recovers.
- Model repo was checking for `model.onnx` instead of `model.json`.
- Added `sync_all()` on uploaded temp files before analysis, preventing async write races.
- `has_yara` feature narrowed to `third_party/yara*` only, not all `third_party/*`.
- Dead features (zero std) are now zeroed to prevent NaN/inf propagation.
- SHAP sorting uses `total_cmp` instead of `partial_cmp`, fixing NaN ordering.

### Optimizations

- SHA256 hashing uses `std::io::copy` instead of manual read loops.
- Single `classify_report()` path replaces three separate inference copies across scan, ps, and server.
- `PsConfig` removed — process scanning shares `ScanConfig`.

### Breaking Changes

- Default thresholds lowered: suspicious 0.97→0.65, hostile 0.99→0.887.
- `Thresholds` validates at construction (range, ordering) with a proper error type.
- `FeatureSpec`, `Model`, `ScanConfig`, `ServerConfig`, `DisplayFilter` fields are private — use accessors.

## 0.2.0 (2026-03-16)

### New Features

- Server mode — Run litmus as a persistent HTTP server with readiness checks and lame duck mode for faster startup.
- Monitoring endpoints — New diagnostic/health endpoints.
- `-u` update flag — Update rules inline from CLI.
- Model data in JSON output — Include model metadata in JSON responses.
- v13 model upgrade — Updated ML model to v13.
- Verbose logging — Added `--verbose` flag with structured logging support.

### Performance

- Improved memory limits — Better memory management under load.
- Faster startup via lame duck mode during initialization.
- XGBoost native upgrade — Updated xgboost-native dependency.

### Bug Fixes

- Ensure output is always provided (no silent empty results).
- Clean up sus/hostile detection thresholds.

### Infrastructure

- Lint rules added — Enforced clippy/formatting standards.
- Tests run before rollout — CI now gates on tests passing.
- Bastille port changed to 8880.
- ORT runtime — Resolved ONNX runtime linking (forked ort, settled on load-dynamic).
