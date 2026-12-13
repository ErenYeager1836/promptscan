# promptscan

[![CI](https://github.com/ErenYeager1836/promptscan/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/promptscan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-brightgreen.svg)](pyproject.toml)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20validated-orange.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html)

> **Static analysis for LLM-integrated Python applications. Finds untrusted input reaching
> prompts and model output reaching dangerous sinks, by taint-tracking the AST. SARIF 2.1.0
> for GitHub Code Scanning.**

---

## Security & Authorization Notice

> [!IMPORTANT]
> `promptscan` analyses source code on disk. It makes no network calls, sends nothing to a
> model provider, and never executes the code it reads. Use it on repositories you own or
> have authorization to test. No live credentials are embedded in this repository; every
> key-shaped string in `fixtures/` is a non-functional placeholder.

---

## What it does

Most LLM security tooling probes a *running* model with adversarial prompts. `promptscan`
does the other half: it reads the **source code** of an application and looks for defects
in how the model is wired up — the plumbing that turns a content problem into a breach.

Two findings carry the tool:

1. **Untrusted input spliced into a prompt** (`PS-101`) — an HTTP request, stdin, a fetched
   page, a database row, or a retriever hit interpolated into instruction text.
2. **Model output reaching a dangerous sink** (`PS-102`) — a completion landing in `eval`,
   a shell, a SQL statement, a filesystem path, an outbound URL, or unescaped HTML.

The second is the one that matters most. Prompt injection on its own is a content problem;
prompt injection whose output reaches `os.system` is remote code execution with the model
as the delivery mechanism.

```bash
$ promptscan app/

1. [CRITICAL] Model Output Reaches Dangerous Sink (PS-102 | CWE-78 | LLM05:2025 Improper Output Handling | confidence: HIGH)
   Location: app/agent.py:51:4
   Issue:    return value of `_ask()` flows into argument 0 of `subprocess.run()` with
             `shell=True`, where it is executed as an operating-system command. Any prompt
             injection against that model call becomes command execution here.
   Flow:
     line 25: Taint source: model response from `oai.chat.completions.create()`
     line 51: argument 0 of subprocess.run()
   Snippet:
         50 |     command = _ask(question)
     >   51 |     subprocess.run(command, shell=True, check=False)
   Remediation: Do not build shell commands from model output. Call the binary directly
                with `shell=False` and an argument list, and validate every element
                against an allowlist.
```

---

## Honest prior art

This space is not empty, and the detector *list* below is not novel. Before writing any
code I surveyed what already exists. Here is what I found, stated plainly.

### Runtime tools — a different job, not competitors

| Tool | What it does | Status (Dec 2026) |
| :--- | :--- | :--- |
| [garak](https://github.com/NVIDIA/garak) | Red-teams a live model with adversarial probes | Active, NVIDIA |
| [promptfoo](https://github.com/promptfoo/promptfoo) | Prompt evaluation and red-teaming harness | Active; acquired by OpenAI, March 2026 |
| [PyRIT](https://github.com/Azure/PyRIT) | Microsoft's risk-identification toolkit for GenAI | Active |
| [NeMo Guardrails](https://github.com/NVIDIA/NeMo-Guardrails) | Runtime input/output rails in front of a model | Active |
| [Guardrails AI](https://github.com/guardrails-ai/guardrails) | Runtime output validation | Active |
| [Rebuff](https://github.com/protectai/rebuff) | Prompt-injection detection | **Archived 16 May 2025** |
| [LLM Guard](https://github.com/protectai/llm-guard) | Input/output scanners | No longer actively maintained |

None of these read your source code. They need a deployed model and a request path.
`promptscan` needs neither and runs in a pre-commit hook. They are complementary, not
alternatives: garak tells you the model can be jailbroken, `promptscan` tells you that
line 51 turns a jailbreak into RCE.

### Static analysis — Semgrep already covers most of this

**This is the honest part.** Semgrep covers the same ground, officially and in the
community:

- Semgrep's registry ships an **AI Security** ruleset (~27 rules) and
  **`p/ai-best-practices`** (100+ rules), spanning OpenAI, Anthropic, Gemini, Cohere,
  Mistral and Hugging Face across Python, JS/TS, Go, Java and Ruby. Coverage includes
  prompt injection, unrestricted tool use, hardcoded API keys, MCP server flaws, and
  agentic code execution.
- Community rulesets cover a near-identical detector list, several using Semgrep's
  **taint mode**: [`toi-cyber/semgrep-llm-security`](https://github.com/toi-cyber/semgrep-llm-security)
  (11 LLM rules + 7 MCP rules, OWASP-LLM mapped),
  [`agentic-semgrep-rules`](https://github.com/basitalisandhu/agentic-semgrep-rules)
  (36 rules, 23 of them Python, CWE and OWASP-LLM mapped, with `ruleid:`/`ok:` fixtures),
  and [`parvbajaj10/llm-security-semgrep`](https://github.com/parvbajaj10/llm-security-semgrep)
  (17 rules, 12 taint-tracking).

Every detector in the table below has a rough Semgrep equivalent. **If you already run
Semgrep, run its AI rulesets — you will get most of this and more languages.**

### So what is actually different here

Four things, none of them "we invented the category":

1. **The interpolation distinction.** Every chat API is *designed* to accept untrusted text
   as a user-role message. `PS-101` tracks a `via_interpolation` bit through the dataflow
   and only reports untrusted data that was *spliced into* instruction text — or placed in
   a system prompt, where severity escalates to CRITICAL. A rule that reports
   `{"role": "user", "content": user_text}` reports every chat application ever written.
2. **Receiver-gated call-site recognition.** `invoke`, `run`, `predict`, `chat` and
   `generate` are ordinary Python method names. `promptscan` treats them as model calls
   only when the receiver was bound to a known model/chain constructor somewhere in the
   file. Verified by test: `migration.run(...)` and `estimator.predict(...)` are not model
   calls, `llm.invoke(...)` is.
3. **Standalone, zero-dependency, standard library only.** No engine to install, no rule
   registry to fetch, no network. `python -m promptscan .` on a clean Python 3.10+.
4. **Measured and published false-positive numbers** (below), with every precision
   decision traceable to a named false positive on a named repository.

What is *not* different: the detector categories, the OWASP-LLM mapping, SARIF output, or
the idea of taint-tracking model output into sinks. Those are prior art.

---

## Detectors

| Rule | Severity | Confidence | OWASP LLM (2025) | CWE | Detects |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **PS-101** | `HIGH` / `CRITICAL` in a system prompt | HIGH on a tier-1 call site | LLM01 Prompt Injection | CWE-1427 | Untrusted input (request, stdin, argv, fetched page, DB row, retriever hit, computed-path file read) interpolated into a prompt via f-string, `%`, `+`, or `.format()` |
| **PS-102** | `CRITICAL`–`MEDIUM` by sink | HIGH for code/command/deserialization | LLM05 Improper Output Handling | CWE-74 (+78/89/22/918/79/95/502) | Model output reaching `eval`/`exec`, `subprocess`/`os.system`, `cursor.execute`, filesystem paths, `requests`/`urllib`, or unescaped HTML |
| **PS-103** | `HIGH` | MEDIUM | LLM02 Sensitive Information Disclosure | CWE-522 | Credentials interpolated into a prompt |
| **PS-104** | `HIGH` credential / `MEDIUM` prompt | MEDIUM | LLM02 Sensitive Information Disclosure | CWE-532 | A credential, or a prompt variable carrying untrusted or secret data, written to a log sink |
| **PS-105** | `MEDIUM` | **LOW** | LLM05 Improper Output Handling | CWE-807 | A branch taken by matching free-text model output against a literal verdict (`if "yes" in verdict:`) |
| **PS-106** | `MEDIUM` / `HIGH` with hidden Unicode | **LOW** — *heuristic* | LLM01 Prompt Injection | CWE-1427 | Agent-directed instructions or invisible Unicode in an MCP/agent tool description (Python decorators, tool constructors, docstrings, and JSON tool definitions) |
| **PS-107** | `HIGH` | HIGH | LLM06 Excessive Agency | CWE-250 | An agent granted `ShellTool`/`PythonREPLTool`, or `allow_dangerous_*=True` |

`PS-105` and `PS-106` are reported at LOW confidence on purpose. `PS-106` is marked
`heuristic` in `--list-rules` and in its SARIF `tags`, because it is lexical pattern
matching, not dataflow. Run `--severity HIGH` for the dataflow-backed findings only.

### OWASP LLM categories deliberately not covered

`LLM03` Supply Chain, `LLM04` Data and Model Poisoning, `LLM07` System Prompt Leakage,
`LLM08` Vector and Embedding Weaknesses, `LLM09` Misinformation, and `LLM10` Unbounded
Consumption are out of scope. They are properties of a deployment, a dataset, or a running
system rather than of a call site, and a static analyser claiming to cover them would be
overclaiming. The one partial exception is `LLM08`: retriever and vector-search results are
treated as untrusted taint sources, so indirect injection through RAG is caught by `PS-101`.

---

## How it works

```
                        Python sources (.py)              JSON tool definitions
                                 |                                  |
                                 v                                  v
                   +---------------------------+        +-----------------------+
                   | tokenize + ast.parse      |        | MCP tool-description  |
                   | - suppressions from       |        | scorer (PS-106)       |
                   |   comments, lexically     |        +-----------------------+
                   +-------------+-------------+
                                 |
                                 v
                   +---------------------------+
                   | File facts (name-based)   |   What is an LLM object? Which
                   | - model/chain bindings    |   `self.x` holds a model? Which
                   | - prompt templates        |   constants are credentials?
                   | - credential constants    |
                   +-------------+-------------+
                                 |
                                 v
                   +---------------------------+
                   | Iteration 1 (silent)      |   Resolves same-file argument and
                   | - param & return taint    |   return taint, instance-attribute
                   | - self.* attribute taint  |   taint, and prompt variables.
                   | - prompt variables        |
                   +-------------+-------------+
                                 |
                                 v
                   +---------------------------+
                   | Iteration 2 (reporting)   |   Forward, flow-sensitive walk.
                   | - UNTRUSTED / LLM_OUTPUT  |   Rules are called at the exact
                   |   / SECRET labels         |   statement, so taint queries see
                   | - via_interpolation bit   |   the environment as of that line.
                   | - rule hooks fire here    |
                   +-------------+-------------+
                                 |
                   +-------------+-------------+
                   |                           |
                   v                           v
        +---------------------+      +------------------------+
        | Console formatter   |      | SARIF 2.1.0 + JSON     |
        | - snippet + flow    |      | - codeFlows (taint)    |
        | - remediation       |      | - security-severity    |
        +---------------------+      | - partialFingerprints  |
                                     +------------------------+
```

All vendor knowledge lives in [`promptscan/registry.py`](promptscan/registry.py) — model
call signatures, taint sources, and the sink table — so adding a provider never touches
the engine. Override it at runtime with `--registry my_providers.json`.

### Why AST and taint tracking rather than regex

| Dimension | Regex / grep | `promptscan` |
| :--- | :--- | :--- |
| Comments and docstrings | `eval(llm_response)` in a docstring matches | Never visited; comments are read only for suppressions, via `tokenize` |
| User-turn vs spliced prompt | Cannot distinguish `content: user_text` from `content: f"...{user_text}"` | `via_interpolation` label bit separates them |
| Generic method names | `invoke` matches everywhere | Gated on the receiver being a bound model object |
| Multi-statement flow | `resp = llm(...)` then `os.system(resp)` on another line is invisible | Flow-sensitive environment carries it, through string methods, attribute chains, and `self.x` across methods |
| Validated output | `shlex.quote(resp)` looks identical to `resp` | Sanitizers, validators, guard clauses and allowlist lookups clear taint |

---

## Measured false-positive rate

A SAST tool without measured precision is not credible, so here are real numbers on real
repositories, including the part that did not go well.

Five open-source projects, shallow-cloned at the commits below, scanned with default
settings:

| Repository | Commit | Files | Lines | Model call sites | Findings |
| :--- | :--- | ---: | ---: | ---: | ---: |
| [open-webui/open-webui](https://github.com/open-webui/open-webui) | `f8e9e6c` | 365 | 155,312 | 3 | **0** |
| [langgenius/dify](https://github.com/langgenius/dify) (`api/`) | `1e17da8b` | 3,642 | 720,727 | 3 | **1** |
| [crewAIInc/crewAI](https://github.com/crewAIInc/crewAI) | `a3bed5b` | 991 | 381,984 | 44 | **2** |
| [assafelovic/gpt-researcher](https://github.com/assafelovic/gpt-researcher) | `38bfe68` | 202 | 24,015 | 5 | **0** |
| [mem0ai/mem0](https://github.com/mem0ai/mem0) | `50d6f44` | 267 | 75,619 | 20 | **0** |
| **Total** | | **5,467** | **1,357,657** | **75** | **3** |

**All 3 findings were manually reviewed. All 3 are true positives**, though two are
borderline and I say so rather than round up:

| Finding | Verdict | Reasoning |
| :--- | :--- | :--- |
| `dify/api/services/api_token_service.py:376` — PS-104 | **True positive** | `logger.warning("Lock timeout for token: %s", auth_token[:10])` writes a credential prefix to logs. Deliberate and low impact, but CWE-532 by the book. |
| `crewAI/lib/devtools/.../docs_check.py:225` — PS-101 | **True positive, borderline** | Repository documentation content is spliced into an OpenAI prompt in a CI doc-updater. A pull-request author controls that content, so a poisoned doc steers what the model writes back. Real indirect injection; low severity because it is a developer tool. |
| `crewAI/lib/devtools/.../docs_check.py:265` — PS-101 | **True positive, borderline** | Same flow, second call site. |

> [!WARNING]
> **3 out of 3 is a sample of three.** It does not establish a precision rate. The
> defensible claim is that the tool is *quiet* on 1.36M lines of real LLM application code,
> not that its precision is 100%. Treat the number below as the more informative one.

### The number that actually matters: 180 → 3

The first working version of these rules reported **180 findings** on the first three
repositories. I reviewed them and almost every one was wrong. Each distinct cause became a
precision fix and a safe-fixture case:

| False-positive cause | Findings | Fix |
| :--- | ---: | :--- |
| `"token"` matched `total_tokens`, `token_count`, `token_id`, `token_type`, `max_tokens` | ~60 | Specific credential fragments plus a veto list for accounting/metadata senses |
| Every `os.environ` / `os.getenv` read treated as a credential | ~15 | The variable's own literal name decides; a computed name reports nothing |
| Streaming dispatch (`if event.type == "response.created"`) read as a security decision | ~55 | Wire-protocol and agent tool-dispatch fields excluded from PS-105 |
| Dict key-presence checks (`"content" in message`) read as substring verdicts | ~8 | Response-envelope keys and `isinstance(x, dict)` guards excluded |
| Cross-function inference marking parameters (`item`, `endpoint`, `picture_url`) as credentials | 8 | SECRET no longer crosses function boundaries at all |
| `pat.token.id` logged — the careful alternative to logging the token | 2 | Credential *metadata* attributes drop SECRET taint |
| Decoded OIDC `id_token_claims` treated as credential material | 4 | `claims`/`payload`/`profile`/`scope` added to the veto list |
| SDK-validated `.parsed` structured output (`Literal["create","update"]`) treated as free text | 3 | `.parsed` strips model-output taint — it is the remediation PS-105 asks for |
| Text parsing read as a decision (`answer.startswith("<think")`, `arguments != ""`) | 2 | Markup-shaped and empty literals are not verdicts |
| `logging.debug(f"stream delta: {chunk}")` in provider adapters | 46 | **Rule removed.** See below. |
| Findings in `examples/`, `evals/`, `benchmarks/` | 3 | Non-production directories skipped by default |

Every one of those is now a case in a `*_safe.py` fixture, so the fix cannot silently
regress.

**One rule was deleted rather than tuned.** "Any model completion written to any log sink"
produced 46 findings on crewAI alone, essentially all of them `logging.debug(f"delta:
{chunk}")` inside provider adapters — true to the rule's letter, worth nothing to a
reviewer, and enough volume to bury the findings that matter. Whether completions may be
logged is a data-retention policy question, not something decidable from a call site. The
code for it is gone; the case lives on in
[`fixtures/ps103_ps104_sensitive_safe.py`](fixtures/ps103_ps104_sensitive_safe.py) as a
must-not-fire test.

### Recall: the bigger unknown

Precision is measurable. Recall is much harder, and the numbers above hide a real
limitation.

On known-answer inputs, recall is complete: **all 57 planted flows** across the
`fixtures/` pairs are found, and the seven safe counterparts produce **0** findings
between them.

On real repositories, recall is bounded by **call-site recognition**, and two of the five
projects are nearly invisible to it:

- **open-webui**: 3 model call sites in 155k lines. It proxies to provider APIs over
  `aiohttp` rather than using an SDK, so there is almost no call site to anchor taint to.
- **dify**: 3 model call sites in 721k lines. Every model call goes through its own
  `invoke_llm` abstraction (396 call sites of it).

Zero findings on open-webui means "promptscan found nothing", not "open-webui is clean".
This is the single largest honest caveat in the tool, and the fix is the registry:

```bash
$ cat dify-registry.json
{ "llm_methods": ["invoke_llm"],
  "llm_constructors": ["ModelInstance", "ModelManager", "LLMNode"] }

$ promptscan eval/dify --registry dify-registry.json
# model call sites: 3 -> 40
```

With that 3-line override, recognised call sites on dify go from 3 to 40 — and the finding
count stays at 1, which is the result you want from a recall improvement: more of the code
analysed, no new noise.

---

## Installation

> [!NOTE]
> Not published to PyPI. Install from source or from the git URL.

```bash
# Run without installing (standard library only)
git clone https://github.com/ErenYeager1836/promptscan.git
cd promptscan
python -m promptscan --help

# Or install
pip install -e .

# Or straight from GitHub
pip install git+https://github.com/ErenYeager1836/promptscan.git
```

---

## Usage

```bash
# Scan a package
promptscan app/

# Dataflow-backed findings only (skips the LOW-confidence heuristics)
promptscan app/ --severity HIGH

# SARIF for GitHub Code Scanning
promptscan app/ --sarif promptscan.sarif

# Machine-readable JSON
promptscan app/ --format json --output findings.json

# CI gate: exit 1 on HIGH or CRITICAL
promptscan app/ --fail-on HIGH

# Turn off the heuristic rules
promptscan app/ --disable-rule PS-105 --disable-rule PS-106

# Teach it an in-house provider or wrapper
promptscan app/ --registry providers.json

# Raise recall on library-style code, at a real cost in false positives
promptscan app/ --assume-untrusted-params

# Detector table
promptscan --list-rules
```

Exit codes: `0` clean (or below `--fail-on`), `1` a finding reached the threshold, `2`
usage error or nothing scannable.

Test, example, evaluation, benchmark, and notebook directories are skipped by default;
pass `--include-tests` to scan them. JSON files are only inspected for MCP tool
definitions when their name suggests tool configuration, unless you pass `--all-json`.

### Suppressions

```python
os.system(plan)                     # nosec
os.system(plan)                     # nosec: PS-102
os.system(plan)                     # promptscan: ignore[PS-102]
os.system(plan)                     # promptscan: ignore-all
```

Suppression comments are read lexically with `tokenize`, never from the AST, so they cannot
affect matching itself.

---

## GitHub Actions

> [!NOTE]
> Both refs below exist: the `v0.1.0` tag is published, and `main` tracks development.
> Prefer the tag, or pin to a commit SHA.

```yaml
name: LLM Security Scan

on:
  push:
    branches: [ main ]
  pull_request:

jobs:
  promptscan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - name: Scan with promptscan
        uses: ErenYeager1836/promptscan@v0.1.0
        with:
          target: '.'
          format: 'sarif'
          output: 'promptscan.sarif'
          severity: 'LOW'
          fail-on: 'HIGH'

      - name: Upload to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'promptscan.sarif'
```

Or without the action:

```yaml
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: |
          pip install git+https://github.com/ErenYeager1836/promptscan.git@v0.1.0
          promptscan . --sarif results.sarif --fail-on HIGH
```

### SARIF conformance

The emitted document validates against the official
[OASIS SARIF 2.1.0 errata01 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json)
with **zero errors**; CI downloads that schema and asserts it on every run. Taint paths are
emitted as `codeFlows`, so Code Scanning draws the source-to-sink hops rather than just
the sink. Each result carries `security-severity` and a `partialFingerprints` entry so
alerts are not re-opened when unrelated lines shift.

---

## What this cannot do

Read this section before trusting a clean result.

**Structural limits of static analysis**

- **Runtime-constructed prompts are invisible.** A prompt assembled from a database row, a
  YAML file, a Jinja template, or a plugin registry has no literal in the source to analyse.
- **Dynamic dispatch defeats it.** `getattr(client, method_name)(**kwargs)`,
  `functools.partial`, decorators that rewrite call signatures, and metaclass-generated
  methods are not resolved.
- **No cross-module dataflow.** Taint crosses function boundaries for **one round within a
  single file**. A tainted value passed through two modules is lost. This is the single
  biggest recall gap after call-site recognition.
- **Branch and loop handling is approximate.** Branches are analysed independently and
  unioned (a may-analysis, which over-approximates), and loop-carried taint is approximated
  with one silent warm-up pass rather than a fixpoint.
- **Python only.** No JavaScript/TypeScript, Go, Java, or Ruby. The Semgrep rulesets linked
  above do cover those.

**Limits of the rules themselves**

- **A clean scan is not a safe application.** It most often means no recognised model call
  site, as open-webui demonstrates above. Check the `Model call sites` count in the summary
  before believing a zero.
- **Vendor coverage is a list, not inference.** If your code calls a model through a
  wrapper the registry does not know, nothing downstream of it is analysed. Add it with
  `--registry`.
- **Sanitizers are trusted by name.** A function called `sanitize_input` is believed. That
  is a deliberate trade: it was the largest single false-positive reducer, and the cost is a
  missed finding inside a misleadingly named function.
- **Guard clauses are trusted structurally.** `if x not in ALLOWED: raise` clears taint
  without checking that `ALLOWED` is actually restrictive.
- **PS-105 cannot see intent.** It cannot tell an authorization gate from a benign branch,
  which is why it is MEDIUM/LOW and why an LLM-as-judge eval harness looks identical to an
  access-control check.
- **PS-106 is lexical.** It scores phrases in tool descriptions. It will miss a politely
  worded poisoning attempt and will flag unusual but innocent documentation. It only reads
  descriptions declared in the scanned project — it does not fetch remote MCP servers, so a
  server that changes its descriptions after approval is outside its reach entirely.
- **No reachability or exploitability analysis.** A flow in dead code reports the same as a
  flow in a public endpoint.

**Not attempted**

- Non-Python languages, cross-repository analysis, model/weight supply-chain checks
  (`LLM03`), training-data poisoning (`LLM04`), embedding-store security (`LLM08`), rate
  limiting and cost controls (`LLM10`), and any runtime probing of a live model.

---

## Development

```bash
pip install -e ".[dev]"
python -m pytest tests -q                    # 76 tests
flake8 promptscan tests --max-line-length=100 --max-complexity=40
python -m promptscan promptscan --fail-on LOW # self-scan: must be clean
```

CI runs tests and lint on Python 3.10–3.13, self-scans this repository and asserts zero
findings, validates the SARIF output against the OASIS schema, and re-checks that every
`*_safe.py` fixture is clean at the lowest severity floor.

### Fixture pairs

`fixtures/` holds a matched pair per detector: a file that must trigger it, and a
near-identical file with the same providers and the same sinks that must not. The safe
halves are the false-positive contract, and they are where every precision decision in the
table above is recorded. If you change a rule and a safe fixture starts firing, the rule
got noisier rather than better.

| Pair | Vulnerable fixture fires | Safe fixture fires |
| :--- | ---: | ---: |
| PS-101 untrusted input in prompts | 10 | 0 |
| PS-102 model output in sinks | 19 | 0 |
| PS-103 / PS-104 sensitive data | 8 (4 PS-103, 3 PS-104, 1 PS-101) | 0 |
| PS-105 security decisions | 8 | 0 |
| PS-106 MCP tool poisoning, Python | 5 | 0 |
| PS-106 MCP tool poisoning, JSON | 2 | 0 |
| PS-107 agent tool configuration | 5 | 0 |
| **Total** | **57** | **0** |

---

## Roadmap

- [ ] Cross-module taint: a project-wide symbol table so flows survive an import.
- [ ] Declarative YAML rule definitions, so a detector can be added without Python.
- [ ] A broader evaluation set with planted vulnerabilities in real applications, to
      measure recall as honestly as precision is measured here.
- [ ] JavaScript/TypeScript via `tree-sitter`, since much agent code lives there.
- [ ] Pre-commit hook packaging.

---

## License

[MIT](LICENSE) &copy; 2026 Nithishvelan M (ErenYeager1836).
