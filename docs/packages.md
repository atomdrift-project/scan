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

A bare `--follow`, and the default, select `all`. `atomscan serve` uses the
same defaults.

`--follow-depth N` sets how many steps to follow. The default is `1`: what
the artifact refers to, and nothing those payloads refer to in turn. `2`
reaches a dependency's own dependencies. Each step multiplies the downloads,
so raise it deliberately.

```bash
atomscan --follow=none ./project              # this tree only
atomscan --follow=dependencies ./project      # only declared dependencies
atomscan --follow --follow-depth 2 ./project  # two steps deep
```

`SCAN_FOLLOW` sets the default for a whole deployment.

A server that stays silent for 1.5 seconds is given up on, and not asked
again. After three timeouts in a row, from any servers, atomscan assumes you
may be offline and follows nothing new for a minute. URLs that appear only in
source comments are not followed, unless the file also looks like a
downloader.

Following contacts registries and the hosts an artifact names; see
[Privacy and network behavior](privacy.md).

## Encrypted archives

atomscan tries common passwords on its own; give it more with
`--zip-password`, as many times as you need:

```bash
atomscan --zip-password infected sample.zip
```
