# Sentinela

[![CI](https://github.com/contatopscode/sentinela/actions/workflows/ci.yml/badge.svg)](https://github.com/contatopscode/sentinela/actions/workflows/ci.yml) [![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) ![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)

Sentinela reviews Python projects with deterministic QA, security, and performance checks. For JavaScript and TypeScript projects it runs the secret scan and, when explicitly authorized, the `package.json` `test` script and the dependency audit. An optional classifier only prioritizes findings produced by those tools; `fake` is the default and works without an API key or model-provider access.

## Installation

Python 3.11 or newer is required. The package is named `sentinela-review` and is **not published on PyPI yet**; the command is `sentinela`.

```bash
python -m pip install "sentinela-review[analysis] @ git+https://github.com/contatopscode/sentinela.git"
sentinela --help
```

The [installation, CI and untrusted code guide](docs/instalacao.md) (in Portuguese) has the step by
step, common errors and the command to review an unknown project in an isolated container. A
review without `--run-tests` or `--check` ignores programs, and relative `PATH` and `PYTHONPATH`
entries, that point into the reviewed project.

From source:

```bash
python -m pip install -e ".[analysis]"
```

For development, install the quality and test tools as well:

```bash
python -m pip install -e ".[dev,openai]"
```

To enable the OpenAI integration, install the optional `openai` extra. The model identifier and current per-thousand-token prices are configured through the environment; no model name or endpoint is fixed in the code.

## Usage

```bash
# Local static analysis; does not run tests from the reviewed project
sentinela review /path/to/project

# Explicitly authorizes running tests from the reviewed project
sentinela review /path/to/project --run-tests

# Explicitly authorizes a network request to audit dependencies
sentinela review /path/to/project --network-audit

# Terminal, CI, or SARIF output
sentinela review /path/to/project --format json
sentinela review /path/to/project --format sarif

# Local evaluation, with no network and the fake classifier
sentinela eval

# Unprivileged image; mount the target read-only
docker build -t sentinela .
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/workspace:ro" sentinela
```

Running tests executes code from the reviewed repository. Use isolation, such as a container, when reviewing untrusted code. Sentinela does not modify that repository. With `--run-tests` Sentinela runs `pytest` for a Python project and `npm test` for each `package.json` with `scripts.test`. `npm test` executes the command declared by the project (including `pretest` and `posttest`), honors the package `.npmrc`, and `--exclude` does not filter what that command reads. Dependency auditing is optional, accesses the network, and only runs with `--network-audit`. Test code may perform its own operations; run it in an isolated environment.

External tools receive a minimal environment (`PATH`, `HOME`, locale and temp directories): keys such as `OPENAI_API_KEY` or `GITHUB_TOKEN` are not passed to the reviewed code through environment variables. If the target's tests need a variable, allow it by name in `SENTINELA_PASSTHROUGH_ENV` (comma-separated). Proxy and certificate settings go by default only to the audit (`pip-audit` and `npm audit`); `npm test` receives them only if the variable is listed in `SENTINELA_PASSTHROUGH_ENV`. These auditors never receive `PYTHONPATH` or `PYTHONHOME`, not even through `SENTINELA_PASSTHROUGH_ENV`.

### Types, lint and coverage for JavaScript and TypeScript

`--check typecheck|lint|coverage` (repeatable) or `SENTINELA_CHECKS` (comma-separated) runs the `tsc`, ESLint and Vitest or Jest already installed in `node_modules`; nothing is downloaded. These commands load the project's configuration, plugins and tests, so they execute its code: take the same care as with `--run-tests`. Their output never reaches the report, only file, line, rule code and counts.

The report (Markdown, JSON and SARIF) and the local UI list every detected command, including `npm test`, as passed, failed, timed out, without a result, unavailable or not enabled.

### Dependency audit

`--network-audit` (the old name `--network-pip-audit` is still accepted) audits the manifests found in the repository:

- `requirements*.txt`, with `pip-audit` in frozen mode (`--no-deps --disable-pip`): no pip and no repository code is run. Only `==` pins; editable and URL dependencies are skipped with a warning, and an unpinned dependency makes the whole file fail with a warning. A file with a `-r`/`--requirement` include is not audited (warning), because frozen mode does not resolve includes.
- `pyproject.toml` with `[project].dependencies`: `pip-audit` resolves the declared dependencies with pip in a temporary venv, without installing the reviewed project. Resolution may build third-party packages shipped only as source, which runs their code. A file with a URL, path or pip option dependency is not audited.
- `package-lock.json`, with `npm audit` for each one. `npm` reads the `.npmrc` of the audited directory (registry, proxy, `strict-ssl`): for untrusted repositories, use an environment without npm credentials.

A missing tool, failure, timeout, invalid response, or a Python manifest that cannot be read or exceeds the read limit becomes a report warning and does not interrupt the review. Each finding points to its manifest.

In Markdown, likely false positives are grouped by rule; use `--show-false-positives` to list them. JSON and SARIF always include every finding.

Virtual environments, `node_modules`, caches and `.git` are skipped. To skip other directories, use `--exclude PATH` (repeatable) or `SENTINELA_EXCLUDE` (comma-separated). A bare name matches at any depth; a path containing `/` is matched from the root.

### Blocking and baseline

By default the review only reports and exits with code 0. `--fail-on SEVERITY` (`critical`, `high`, `medium`, `low` or `info`) fails the run when there is a new finding at that severity or above:

```bash
sentinela review . --write-baseline base.json            # records the current findings
sentinela review . --fail-on high --baseline base.json   # fails only on new ones
```

- `SENTINELA_FAIL_ON` and `SENTINELA_BASELINE` do the same through the environment; the option wins over the variable, and `--fail-on none` turns blocking off.
- Exit codes: `0` review done and gate passed (or off); `1` there is a new finding; `2` usage or operational error (path, configuration, baseline unreadable or larger than `SENTINELA_MAX_FILE_BYTES`, failure writing the baseline or SARIF).
- A new finding is one outside the baseline; without a baseline, all of them count. A finding the classifier marks as a false positive does not block.
- The baseline identifies each finding by its id plus a content fingerprint (a hash, never the secret text); for a private key, the block is hashed from `BEGIN` to the `END` of the header's own family (including a single-line key, without text after `END`), up to 512 lines. Several keys on the same line produce one finding per block, with a `:2`, `:3`… suffix from the second one on; on a key's line only the `BEGIN` and `END` markers are masked for the other rules, so each distinct secret on the same line (before `BEGIN`, after `END`, before `END` or several on one line) gets its own finding — matches of the same rule get a `:2`, `:3`… suffix in the id — fingerprinted from the value that triggered it, and a placeholder before it does not hide a real literal value. The same text with the same value matched by two rules counts once; overlapping matches with different values (such as a token inside a larger value) produce separate findings, each fingerprinted from its own value. A placeholder is only recognized at the start of a word or segment, not in the middle of a larger token, and a value carrying a specific token (AWS, GitHub) is not discarded as a placeholder or as a reference (even with a prefix or symbol such as `env.`, `*`, `<` or `{`, or with a bare `&`, spaces or escaped quotes inside quotes): the whole value gets its own finding; following parameters separated by `&`, `;` or `,` stay outside that value. A larger block, one without a closing marker or with another `BEGIN` before `END` marks the scan as incomplete and fails the gate. Replacing a secret on the same line, or the body of a private key while keeping the header, counts as a new finding; if the line or the content changes, the finding may block again.
- The file holds id, fingerprint, analyzer, rule, file and line, never title or evidence. `--write-baseline` takes precedence over `--baseline` in the same run.
- A failing analyzer, external tool or SARIF input becomes a report warning and does not fail the run. If the `SENTINELA_MAX_FINDINGS` cap (default 200) truncates the report, if any text file is left out of the scan (above `SENTINELA_MAX_FILE_BYTES` or a read error, warning `Arquivo não lido:`) or if a directory cannot be walked (warning `Diretório não lido:`), the gate fails with code 1 instead of judging an incomplete scan: raise the cap or the file limit, or reduce noise with `--exclude`. Binaries are recognized by a NUL byte in the sample (first 8192 bytes, or up to `SENTINELA_MAX_FILE_BYTES` for a file above the limit) and stay out of the scan; a file above the limit without a NUL byte in that sample counts as an omitted text file and fails the gate.

#### pre-push hook

To block `git push` in a reviewed project, create the baseline once, at its root:

```bash
sentinela review . --write-baseline .git/sentinela-baseline.json
```

Then create the hook (if a `pre-push` hook already exists, add the command to it instead of overwriting it, keeping `|| exit $?` so a later successful command cannot hide a Sentinela failure):

```sh
cat > .git/hooks/pre-push <<'EOF'
#!/bin/sh
sentinela review . --fail-on high --baseline .git/sentinela-baseline.json || exit $?
EOF
chmod +x .git/hooks/pre-push
```

The hook runs at the repository root and analyzes the files as they are on disk, not the commits being pushed. Do not add `--run-tests`, `--check` or `--network-audit`: running tests and accessing the network should not happen on an automatic trigger. Anything under `.git/` is not versioned; to version the baseline, use another path. In worktrees and submodules `.git` is a file, so another path is needed there too.

### GitHub Action

The local Action posts a single pull request comment and updates it on every run. On fork PRs without write permission, the report stays in the job summary only. The calling workflow must grant only the permissions specified in the plan: `contents: read` and `pull-requests: write`.

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v7
    with:
      persist-credentials: false
  - uses: contatopscode/sentinela@COMMIT_SHA
```

Replace `COMMIT_SHA` with a commit from `main`. With `persist-credentials: false`, the checkout token is not stored in `.git/config`, where the target's tests could read it.

By default, the Action does not run target tests or query the network for advisories. Enable those options deliberately with the `run-tests`, `checks` (for example, `typecheck,lint`) and `audit-dependencies` inputs. Install the project's dependencies first. Do not use `pull_request_target` to run untrusted pull request code.

#### Code scanning (SARIF)

With `upload-sarif: "true"`, findings also go to the repository's **Security → Code scanning** tab as alerts with line and severity. The job needs `security-events: write`. On fork PRs the upload is skipped. Dependency vulnerabilities point to the manifest; findings without a file become run notifications. The `exclude` input passes extra directories to skip (`SENTINELA_EXCLUDE`), and the `sarif-file` output points to the generated file.

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v7
    with:
      persist-credentials: false
  - uses: contatopscode/sentinela@COMMIT_SHA
    with:
      post-comment: "false"
      upload-sarif: "true"
```

On the CLI, `--sarif-output FILE` writes SARIF next to the main report without running the analysis again.

## Analyzers

- **QA:** runs tests only with `--run-tests`, detecting what the project declares:
  - `pytest`, when there is a `test_*.py` or `*_test.py` file, or configuration at the root (`pytest.ini`; `[tool.pytest.ini_options]` in `pyproject.toml`; `[pytest]` or `[tool:pytest]` in `setup.cfg` or `tox.ini`);
  - `npm test`, for each `package.json` with a non-empty `scripts.test`. A package below another one that already declares the script is not run again, and a `package.json` that is unreadable, invalid, larger than `SENTINELA_MAX_FILE_BYTES` or has no such script is silently ignored. Dependencies must already be installed (Sentinela does not run `npm install`).

  Each failing suite is retried once to identify flaky failures, and the timeout applies per suite. Per-test durations exist for the pytest suite only. Changed files with no covered lines come from pytest (requires `pytest-cov`) or, for JS/TS, from `--check coverage`; durations come from the JUnit report written by pytest (the finding points to the collected file with an opaque identifier, and durations above the timeout are discarded), never from its output text. When no suite is detected, or pytest collects no tests, the report carries a warning. Test output never goes into the report.

- **Security:** detects local secret patterns with masked evidence in any text file of the repository (excluding `.d.ts`, `.d.mts`, `.d.cts` declarations and `*.min.*`), including unquoted forms in `.env`, YAML and INI (`KEY=value`, `key: value`) and in SQL (`PASSWORD 'value'`). The evidence of these findings is only the marker, never the line content; references and placeholders are ignored (a prefix such as `dev-` or `test-` only counts when the value is a phrase of three or more lowercase words, with no digit) and, in source code, an unquoted value only counts when it has a digit. Uses Bandit when installed. `pip-audit` and `npm audit` query advisories only when explicitly enabled.
- **Performance:** detects nested loops as a heuristic, uses Radon for complexity, and measures test durations during an authorized QA run.

Missing external tools do not stop other analyzers; the report includes warnings. Select analyzers with the comma-separated `SENTINELA_ANALYZERS` variable (`qa,security,performance`).

### External tools and SARIF

Sentinela aggregates results from tools that emit SARIF 2.1.0 instead of reimplementing rules per language. Two inputs:

- `--tool NAME` (repeatable) or `SENTINELA_TOOLS`, running a tool from the registry: `semgrep`, `trivy` and `ruff` (Python). This is opt-in: the tools must be installed, and Semgrep and Trivy download rules or databases from the network.
- `--sarif-input FILE` (repeatable) or `SENTINELA_SARIF_INPUT`, aggregating an already generated SARIF file from any other tool.

Each result becomes a finding with tool, rule, file, line and severity; accepted suppressions are dropped. When the rule declares no analyzer, tags define the area (security, performance or quality). The message goes through masking before becoming a title and the evidence stays empty; masking recognizes composite identifiers (`DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`), unquoted values, and same-family quoted values (double, single or backtick quotes) with escaped quotes — an escaped quote does not end the value, so the suffix after it is masked too —, as well as unclosed quotes, which mask the rest of the line, preferring to over-mask rather than leak. Relative URIs are normalized, and one pointing outside the root keeps only the file name. A missing tool, an unreadable SARIF or an exit code other than 0 becomes a warning without failing the rest of the review; on a failure code the tool output is discarded.

Adapters that declare a language (currently `ruff`) only run when it is detected from file extensions; if an enabled tool does not apply, the report says so in a warning. When no language is detected at all, the requested tool runs anyway. When a tool matches a detected language and is not enabled, the report suggests it with the `--tool` command: in `suggestions` in JSON and in the "Sugestões" section in Markdown.

`ruff` uses the reviewed repository's own configuration, but runs with `--no-cache`, `--no-fix` and `--no-fix-only`: it writes no `.ruff_cache` and applies no fixes, even if that configuration asks for them.

Exclusions (`--exclude` and `SENTINELA_EXCLUDE`) are passed to the `--tool` tools (`--exclude` for Semgrep; `--skip-dirs` and `--skip-files` for Trivy; one `--extend-exclude` per entry for Ruff) and also filter their findings. Glob special characters are passed escaped with `\`, so they match literally. When an entry cannot be passed safely (`[` for Semgrep; a comma or double quote for Trivy; a comma for Ruff; and, on Windows, any entry needing an escape for Trivy or Ruff), the report carries a warning: the tool may read that path, although its findings are still filtered out. `--sarif-input` files are aggregated as generated.

Text files larger than `SENTINELA_MAX_FILE_BYTES` (default 1 MiB) and binary files are skipped by the secret scan.

## Classification and privacy

`SENTINELA_CLASSIFIER` accepts `fake` (default) or `openai`. Fake mode makes no external calls. To enable OpenAI, set `OPENAI_API_KEY`, `SENTINELA_CLASSIFIER_MODEL`, `SENTINELA_INPUT_COST_PER_1K_USD`, and `SENTINELA_OUTPUT_COST_PER_1K_USD`. Prices must match the provider's current pricing. `SENTINELA_MAX_COST_USD` sets the per-run estimated budget. The estimate uses token usage returned by the SDK and a reservation based on input size and the output limit; it cannot guarantee the exact billed amount.

Before any model call, common keys, tokens, credential assignments (including same-family double, single or backtick quotes, with escaped or unclosed quotes), values without a separator starting at 8 raw characters (quoted — each escaped sequence counts as two — or credential-like unquoted tokens) and high-entropy strings are masked. Sent evidence is limited by `SENTINELA_MAX_EVIDENCE_CHARS`. The response must validate against the Pydantic schema and contain exactly the submitted IDs; invalid responses receive up to two retries. If they remain invalid, the original severity is retained and the finding is marked unclassified.

`SENTINELA_MAX_FINDINGS`, `SENTINELA_MAX_FINDINGS_PER_CALL`, `SENTINELA_MAX_OUTPUT_TOKENS`, `SENTINELA_TOOL_TIMEOUT_SECONDS`, `SENTINELA_REQUEST_TIMEOUT_SECONDS`, and `SENTINELA_MAX_REPORT_CHARS` adjust process and report limits.

Model decisions can be stored in a local SQLite cache at `~/.cache/sentinela/decisions.sqlite3` (or the path set by `SENTINELA_CACHE_PATH`). The cache stores decisions, not code or evidence. Do not enable OpenAI mode if you do not want masked findings sent to the provider.

## Evaluation

`eval/` contains 59 synthetic code cases (Python, TypeScript, SQL, YAML and `.env`), expected results, and an offline run using static tools and the fake classifier. In the run validated in this environment, analyzers matched all 59 expected cases (dataset precision and recall: 1.00), with zero external cost. Latency and percentiles are measured on each run by `python eval/run_eval.py`.

This small curated set validates the local workflow; it is not an independent evaluation on real-world repositories and does not measure a remote model's quality. JEV and the explainer are not included in this version: there is no adapter based on verified JEV documentation, and the explainer is optional in the plan.

## Development

```bash
python -m pip install -e ".[dev,openai]"
pre-commit install

ruff check .
ruff format --check .
mypy src
pytest --cov=sentinela   # minimum coverage: 80%
python eval/run_eval.py
```

CI runs these steps on Linux, macOS and Windows with Python 3.11 to 3.13.

## Contributing

Contributions are welcome! Read the [contributing guide](CONTRIBUTING.md) (Portuguese; issues and PRs in English are fine) and the [code of conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately as described in the [security policy](SECURITY.md). Release notes are in the [CHANGELOG](CHANGELOG.md).

See [docs/architecture.md](docs/architecture.md) for contracts and limits. Repository rules are in [AGENTS.md](AGENTS.md). Sentinela is distributed under the [MIT License](LICENSE).
