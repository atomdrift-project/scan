# Scanning packages and dependencies

A supply-chain attack arrives as code you never chose to read: a dependency,
an installer, a CI action. Atomdrift Scan fetches any of them and judges it
before it reaches your build.

## Scan a package by name

```bash
# The pkg: prefix is optional:
atomscan purl npm/left-pad@1.3.0
atomscan purl pkg:pypi/requests@2.31.0
```

The argument is a [Package URL](https://github.com/package-url/purl-spec).
Leave the version off and you get the registry's current release.

atomscan downloads and unpacks the package. It does not install it, and it
never runs an install script. Above the verdict you get what the registry
says about the package: its age, publisher, downloads, license, and any
deprecation notice.

## Scan a download

```bash
atomscan url https://example.com/install.sh
```

If you were about to pipe that URL into a shell, scan it first. atomscan
fetches the bytes and judges them; nothing is executed.

## Scan a project

```bash
atomscan ./project
```

atomscan reads the manifests and lock files in the tree and, by default,
follows what they name.

## Following references

A package can be clean in itself and still depend on, or download, one that
is not. `--follow` fetches what the scanned artifact refers to, analyzes it,
and folds the result back into the verdict. It is experimental.

Choose what to follow:

- `dependencies`: what manifests and lock files declare
- `references`: packages and URLs named by install and download commands
- `ci-actions`: third-party actions named in CI configuration (this also
  implies `dependencies`)
- `all`: everything above
- `none`: only the artifact you asked about

A bare `--follow`, and the default, select `dependencies,references`.

`--follow-depth N` sets how many levels to follow. The default is `1`: what
the artifact refers to, and nothing those payloads refer to in turn. `2`
reaches a dependency's own dependencies. Each level multiplies the downloads,
so raise it deliberately.

```bash
atomscan --follow=none ./project              # this tree only
atomscan --follow=all ./project               # include CI actions too
atomscan --follow --follow-depth 2 ./project  # two levels deep
```

`SCAN_FOLLOW` sets the default for a whole deployment.

Following contacts registries and the hosts an artifact names; see
[Privacy and network behavior](privacy.md).

## Encrypted archives

atomscan tries common passwords on its own; give it more with
`--zip-password`, as many times as you need:

```bash
atomscan --zip-password infected sample.zip
```

## Supported registries

atomscan fetches packages through
[fletch](https://github.com/atomdrift-project/fletch), whose README lists the
ecosystems it resolves.

> **To be written**
>
> - A table of the registries `atomscan purl` accepts, with one working PURL
>   for each.
> - Package formats recognized on disk, by ecosystem.
> - Manifests and lock files that are read, by ecosystem.
> - Private registries, mirrors and proxies: what is supported.

## Recipes

> **To be written**
>
> - Vet a package before `npm install`, `pip install`, `cargo add`.
> - Vet every dependency in a lock file.
> - Check only what a pull request adds or changes
>   ([isomer-action](https://github.com/atomdrift-project/isomer-action)).
> - Scan a container image.
> - Scan an editor or browser extension.
> - Scan a GitHub repository or release asset.
> - Scan a `curl | sh` installer before running it.
> - Gate a registry mirror or artifact store on upload.

## Reading a dependency verdict

> **To be written**
>
> - How a dependency's verdict changes its parent's verdict.
> - Nested cards, and `intel/reference/…` findings.
> - What the registry record adds: package age, publisher, deprecation.
> - What happens when a dependency cannot be fetched.

## Cost and limits

> **To be written**
>
> - Requests and time for each `--follow-depth`, measured on real projects.
> - Download budgets, timeouts and rate limits.
> - What is cached, where, and for how long.
> - `--registry-map`: scanning offline with registry records collected
>   earlier.

## What is and is not detected

> **To be written**
>
> - Attack classes covered: malicious install scripts, staged downloaders,
>   credential theft, compromised maintainers.
> - Attack classes not covered: known vulnerabilities (CVEs), license
>   problems.
> - Typosquatting and dependency confusion: what atomscan sees and does not.
