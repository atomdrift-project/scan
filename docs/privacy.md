# Privacy and network behavior

We don't collect telemetry. By default, atomscan can ask about a file by
its SHA-256 without uploading the file. Here's what goes over the wire.

| Connection | What the other end sees | Turn it off |
| --- | --- | --- |
| Rule, model, and filter updates | Requests for new bundles when yours are over a day old | `--no-update` after installation |
| Release check | A daily check for a newer atomscan | `SCAN_NO_UPDATE_CHECK=1` |
| [OpenHash](#atomdrift-openhash) | SHA-256 digests and public package names | `--local` |
| [Dependencies and downloads](packages.md#following-references) | Registries and hosts see requests for packages and URLs found in the code | `--follow=none` |
| [`drift` with one package](packages.md#compare-two-releases) | The package's registry sees a request for its version list | Name both releases |

**`--local` disables OpenHash.** Updates, downloads, and any LLM or hopper you
configured can still use the network. For no network access, use `--offline`.

## Atomdrift OpenHash

We check digests for local files of 1 MiB or more that our filters don't
already know are good, flagged files of any size, and fetched artifacts.
For public registries we can also look up the package URL (PURL).

These lookups omit file contents, paths, filenames, and download URLs.
They go to `api.atomdrift.org` or, for paid feeds, `api.atomdrift.com` over HTTPS.

`atomscan serve` asks about the files and packages its callers send under the
same rules. `/v1/lookup` also asks about any SHA-256 or public package a caller
looks up that the server can't answer itself. Start it with `--local` to turn
this off.

## Optional services

- With [`--llm`](LLM.md) or `SCAN_LLM`, your chosen endpoint receives findings
  and code excerpts. Preview the message with `atomscan -f interpret FILE`.
- With [`--hopper`](https://github.com/atomdrift-project/hopper) or `SCAN_HOPPER`,
  atomscan can upload results and the files themselves. Set `SCAN_NO_UPLOAD=1`
  to keep CLI lookups without uploads.

Check your [environment variables](env_vars.md) if you didn't set these on the command line.

## Scanning offline

Run `atomscan rules update` while connected, then `atomscan --offline ./project`.
Offline scans skip remote lookups, updates, downloads, and LLMs.
If your build can't load the installed rules, update them while online.

For an air-gapped machine, transfer a [container image](containers.md#scan-the-current-directory)
with the rules and models built in, or copy the `cleave` and `scan` directories
from a matching installation. Look under `~/Library/Application Support/atomdrift/`
on macOS or `~/.local/share/atomdrift/` on Linux.
