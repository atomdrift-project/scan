# Atomdrift Scan documentation

Atomdrift Scan (`atomscan`) tells you whether a file, archive, package, URL,
or running process is benign, suspicious, or hostile, by reading what the
code does. It never runs it.

We have a [speedy 5-question survey](https://atomdrift.org/survey) to learn how
& why you are using Atomdrift, and what improvements we should make. We would
love to hear from you! 🙏

## Start here

- [Getting started](getting-started.md)\
  Install atomscan, run your first scan, and see a detection.
- [Understanding results](results.md)\
  Read a verdict, see what earned it, and decide what to do.
- [Scanning packages and dependencies](packages.md)\
  Vet a package and everything it pulls in before it reaches your build.
- [CI and automation](INTEGRATION.md)\
  Gate a pipeline on the exit code, and choose a sensitivity level.
- [Privacy and network behavior](privacy.md)\
  What leaves your machine, why, and how to switch each part off.
- [How it works](how-it-works.md)\
  How a verdict is reached, and where it falls short.
- [Optional LLM support](LLM.md)\
  Add a second opinion from a local or hosted model.
- [FAQ](FAQ.md)\
  Short answers, including what to do when it flags a tool you trust.

## Containers

- [Docker and Podman](containers.md) — scan a directory, run the API, or build an image
- [Kubernetes](kubernetes.md) — deploy on any cluster, with examples for Minikube, GKE, and EKS
- [Cloud Run](cloud-run.md) — serve the API over HTTPS and scale to zero

## Reference

- [Grading with drift or ClamAV](grading.md)\
  How file, release and ClamAV findings affect severity and confidence.
- [JSON output](JSON.md)\
  Every field of `--format json` and `--format json-full`.
- [Server API](SERVER_API.md)\
  `atomscan serve`: an HTTP daemon that decides whether to let an artifact through.
- [Environment variables](env_vars.md)\
  Settings for CI and integrations, and the flags they stand in for.

For every flag, run `atomscan --help` or `atomscan <command> --help`.
