# Optional LLM support

Add `--llm`, and an LLM gives a second opinion on files worth a closer look.
It reads the findings and the code behind them, and its grade is blended into
the verdict.

```bash
atomscan --llm ./project                             # your own server on localhost:8000
atomscan --llm=http://model-host:8000/v1 ./project   # ...or at any URL
atomscan --llm=claude ./project                      # a hosted service
atomscan --llm=claude:opus ./project                 # a specific model
atomscan --llm=claude:opus@high ./project            # ...thinking harder
```

Curious what gets sent? [See for yourself](#what-the-llm-sees).

## Pick a service

| `--llm=` | Default model | Key file |
| --- | --- | --- |
| `claude` | the newest Haiku | `~/.tok/claude` |
| `gemini` | `gemini-flash-lite-latest` | `~/.tok/gemini` |
| `openai` | `gpt-6-luna` | `~/.tok/openai` |
| `openrouter` | `openrouter/auto` | `~/.tok/openrouter` |
| `trustedrouter` | `trustedrouter/auto` | `~/.tok/trustedrouter` |
| `local`, or no value | the largest one served | `~/.tok/llm`, if your server wants one |
| `https://host/v1` | the largest one served | `~/.tok/llm`, if your server wants one |

Hosted services bill your key for every file they grade, so each defaults to a
small model.

Running your own? Any server that speaks the OpenAI API works, including vLLM
and Ollama. We recommend [`Qwen/Qwen4-35B-A3B`](https://huggingface.co/Qwen/Qwen4-35B-A3B).

## Add your key

Set `SCAN_LLM_KEY`, or save the key to the service's file with mode 0600. If
both exist, the variable wins.

A key only ever goes to the service it belongs to.

## Pick a model

Add a model, an effort, or both: `NAME:MODEL@EFFORT`.

- **Model** is the service's own name for it: `openai:gpt-6-luna`,
  `openrouter:qwen/qwen3.8-27b`. TrustedRouter's are
  [listed here](https://api.trustedrouter.com/v1/models). Claude takes short
  names too: `opus-5.5` means `claude-opus-5-5`, and `opus` means the newest
  Opus.
- **Effort** is `low`, `medium`, `high`, `xhigh`, or `max`, though not every
  model takes every level. Leave it off and Claude, Gemini, and OpenAI models
  use their defaults; everything else skips thinking.

A base URL has no room for a model, so name it with `--llm-model`:

```bash
atomscan --llm=http://model-host:8000/v1 --llm-model=my-model@high ./project
```

## Fail over

List several services and atomscan tries them in order, stopping at the first
that answers. Put the one you pay for last:

```bash
atomscan --llm=https://llm.example/v1,claude:sonnet,openai ./project
```

`SCAN_LLM_KEY` covers the first service; the rest read their key files. A
service with no key is skipped with a warning, as long as another works.

## What the LLM sees

`-f interpret` prints the exact message `--llm` sends. Here, a 9.9 MB VS Code
extension becomes 27 KB:

```console
$ atomscan -f interpret MRX7999.perplexicode-kilo-4.5.0.vsix
== PRIMARY MRX7999.perplexicode-kilo-4.5.0.vsix ==
MRX7999.perplexicode-kilo-4.5.0.vsix	vsix 9.9MB 356	perplexicode-kilo — MRX7999
  claims  file="PerplexiCode Kilo" version="4.5.0"
  about  "Kilo Code-style autonomous coding agent (Code / Architect / Ask / Debug / Orchestrator / Review mode…"

    MRX7999.perplexicode-kilo-4.5.0.vsix/extension/media/migration/perplexicode-migration-bridge.vsix/extension/extension.js	javascript 3KB 8
    // 7 import/library
    | const vscode = require('vscode');

    [...]
    |     for (const meta of getMetas()) {
    |       const sessionToken = await context.secrets.get(SESSION_KEY_PREFIX + meta.id);
    |       if (!sessionToken) {
    [...]

  MRX7999.perplexicode-kilo-4.5.0.vsix/extension/out/cli.js	javascript 1.0MB 209
  [...]
  |       _fetchCsrfToken(sessionToken) {
  // 256 import/builtin
  |         const https11 = require("https");
  |         return new Promise((resolve13) => {

  |             hostname: "www.perplexity.ai",
  // 260 communications/http
  |             path: "/api/auth/csrf",
  // 261 communications/http
  |             method: "GET",
  |             headers: {
  // 263 communications/http
  |               "Cookie": `__Secure-next-auth.session-token=${sessionToken}`,
  [...]
```

Each file gets a header: path, type, size, and score. Lines starting
with `//` are findings, as a line number and a category. Lines starting with
`|` are the sample's own code. The LLM answers in one line:

```text
{"grade":"benign|suspicious|hostile","reason":"<=5 words"}
```

The exchange is tuned for three things:

- **Repeatable.** The grade depends only on the message, never on the ML
  score. Answers are cached by model, prompt, and message, so the same input
  gets the same grade. Servers that take a temperature get 0.
- **Cheap.** Only files that earn a closer look are sent, as the lines around
  their findings rather than whole files. The reply is one line, the defaults
  are small models, and your own server skips thinking unless you ask for it.
- **Hard to talk around.** The LLM is told everything in the message is
  attacker-controlled. Sample text can't pose as a finding, because every
  source line carries the `|` gutter. If a sample addresses its grader, a
  softer grade is thrown out. Only the grade and a short reason are kept, and
  the reason is stripped of terminal escapes.

The scanner still decides. The LLM can nudge a verdict a step, and can't make
a file hostile unless the scanner's own evidence already points that way.

## Amazon Bedrock

Bedrock isn't supported yet. Use `claude` or `openrouter`, or point `--llm` at
a gateway that speaks the OpenAI API.
