# Binary Signal Triage

[![Verification](https://github.com/nullviper1/binary-signal-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/nullviper1/binary-signal-triage/actions/workflows/ci.yml)

A local second opinion for the analyst deciding which attachment to investigate. Inspect a Windows PE, Linux ELF, MIME message or JavaScript file and get a small evidence card. An optional local model can suggest an investigation lead. The file, its paths and its strings stay out of the model request.

**v0.1.0 is for analyst review.** Never use a routine result to close an alert or approve a file. The benign Windows sample exceeded our target for unnecessary reviews. There is no automatic blocking or remediation.

![Terminal replay of a harmless email, review decision and evidence JSON](docs/review.gif)

## Try it

From a clean checkout with Python 3.12 and pipx, run the following. An intentional review returns exit code 1.

```sh
pipx install .
signal-triage inspect fixtures/example.mail
```

```text
MIME   252 bytes   parser ok
REVIEW   5/100   entropy 5.00 bits/byte
parts 1   attachments 0   executable hints 0
URL markers 0   instruction markers 1
R5   External reference or instruction-like content
Evidence card   266 ASCII bytes   source strings excluded
```

The [training email](fixtures/example.mail) quotes an instruction in a harmless report. The rule flags the quotation. The model view contains the count and leaves the words out. This is a useful example of why a person needs to make the final decision.

```sh
signal-triage inspect fixtures/example.mail --format json
signal-triage inspect fixtures/example.mail --format sarif
signal-triage inspect fixtures/demo.js --kind js
```

Use `--kind mime` for mail without recognized headers and `--kind js` for JavaScript. PE and ELF use file signatures. The default command runs without a model, credentials or networking. Inputs must be regular files up to 4 MiB, with a 1 MiB JS limit. Exit codes are 0 routine, 1 review, 2 abstention and 3 operational failure. Missing evidence and processing failures require human attention. See [the operating guide](docs/operations.md) for a disconnected Docker run, authenticated team API, enrollment, backup and removal.

## Measurements

Python 3.12.16 on Windows. The dataset contains 2,000 distinct inputs across four cohorts. Benchmarks separate direct parser and JSON time from starting a fresh worker. Every row in the last column uses 25 isolated calls. Timings describe this machine under load.

| Source | Files | Parsed | Review | Abstain | Direct p95 | Isolated p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Windows System32, build 26300 | 600 | 600 | 7 | 0 | 156.65 ms | 1,442 ms |
| Ubuntu 26.04.1 system files | 600 | 600 | 3 | 0 | 83.17 ms | 1,913 ms |
| Historical SpamAssassin ham | 500 | 499 | 0 | 1 | 4.61 ms | 1,110 ms |
| npm 11.21.3 source tree | 300 | 299 | 0 | 1 | 11.51 ms | 1,537 ms |

On presumed-benign inputs the false-review proxy was **1.17% PE, 0.50% ELF, 0.83% pooled**. The corresponding one-sided 95% exact binomial upper bounds are 2.18%, 1.29% and 1.41%. Both platforms miss the proposed upper bound below 1%. Related software families make statistical independence uncertain. No customer traffic, independently certified clean corpus or raw malware was used.

All 1,200 binary prefixes truncated to 32 bytes were rejected. A separate check ran 50 of those through isolated processes without a timeout or abnormal exit. The full-input sample had 100/100 matching worker and direct results. Four small rejection templates each had 1,000 variations. These early rejection checks say little about deeply damaged structures. One mail sample and one JS sample also produced abstentions in the ordinary workload.

### How much context did the card save?

Token counts use `cl100k_base`. The reference is the same serialized numeric evidence with a 256-bin byte histogram. The card omits that field. Source strings are absent in both paths. Totals include the two abstentions.

| Evidence | Reference | Card | Reduction | Largest card |
| --- | ---: | ---: | ---: | ---: |
| PE | 393,324 | 52,607 | 86.63% | 95 |
| ELF | 374,836 | 52,599 | 85.97% | 95 |
| MIME | 303,264 | 44,439 | 85.35% | 90 |
| JS | 180,892 | 26,105 | 85.57% | 90 |
| **Total** | **1,252,316** | **175,750** | **85.97%** | **95** |

The serializer caps the standalone card at 800 ASCII bytes, which fits 800 tokens with ordinary byte-level BPE. Instructions, transport wrappers and model output are extra. This is a representation comparison. API spending, analyst time and equivalent investigation quality remain unmeasured.

### What information is lost?

A separate [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) experiment used 83,997 held-out benign and malicious **feature records**. A fixed logistic comparator gets a second run with the omitted histogram restored. These scores describe the external metadata experiment only. The shipping triage rules and the advisory model have no measured malware recall.

| Format | Comparator | Precision | Recall | F1 | False positive rate |
| --- | --- | ---: | ---: | ---: | ---: |
| ELF | Entropy threshold | 0.78272 | 0.14950 | 0.25105 | 4.15% |
| ELF | Size and entropy | 0.74111 | 0.77150 | 0.75600 | 26.95% |
| ELF | Size, entropy and histogram | 0.91626 | 0.84250 | 0.87783 | 7.70% |
| Win64 | Entropy threshold | 0.85519 | 0.28185 | 0.42397 | 4.77% |
| Win64 | Size and entropy | 0.74433 | 0.83903 | 0.78884 | 28.82% |
| Win64 | Size, entropy and histogram | 0.90207 | 0.84472 | 0.87246 | 9.17% |

The two-feature fit uses a subset of the card’s fields. Other card fields were unavailable on comparable terms across formats. Neither fit models the full card. The histogram improves F1 on both slices, so compressing the model input is a trade-off. Do not discard local forensic evidence.

Restoring the histogram changes the evidence available for classification. Retain the original file within the approved case system. An analyst can go back to it when the summary is insufficient. Repeated SHA-256 rows were collapsed before scoring. The first four weeks fit the comparators and the last eight measure them. This differs from the original paper’s split.

[Full control results](reports/controls.json) · [Metadata confusion matrices](reports/metadata.json) · [Dataset and reproduction guide](docs/protocol.md) · [Sample SARIF](reports/example.sarif)

## How it works

```mermaid
flowchart LR
    A[Local file] --> C[CLI]
    C --> W[Single-use worker]
    C -->|Signed grant| S[Optional team API]
    S --> W
    S --> D[(SQLite audit)]
    W --> P[Typed observations]
    P --> R[Review rules]
    R --> E[Bounded JSON card]
    E --> T[Analyst or SARIF]
    E -. Opt in .-> M[Loopback model]
    M --> V[Validate hypothesis]
    V --> T
```

PE and ELF parsers count sections, sampled section entropy, writable executable flags and imports or undefined dynamic symbols. MIME reports message parts and attachment names that end in executable extensions, as counts. Tree-sitter parses JavaScript syntax without running it. URL and phrase counts inspect literal bytes. No archive expansion, decompilation, external indicator lookup or decoding of hidden instructions is attempted.

| Rule | Points | Reason |
| --- | ---: | --- |
| R1 | 30 | Evidence incomplete, failure, timeout or unsupported format. Always abstain. |
| R2 | 20 | High entropy on a file or sampled section of at least 4 KiB |
| R3 | 20 | Writable executable section or executable attachment hint. Always review when parsing succeeded. |
| R4 | 25 | Two or more of the entropy, structural and context indicators |
| R5 | 5 | URL or instruction marker. An instruction marker alone requests review. |

The sum is a priority score on 0–100. It has no calibrated probability interpretation. R1 takes precedence. Otherwise R3, a literal instruction marker or a score of 40 or more requests review.

## Optional local model

The CLI can send a validated card to a local OpenAI-compatible chat endpoint on `127.0.0.1:11434`. Confirm that the service is local, trusted and configured for your data policy. Server-side forwarding or retention is outside this tool’s control.

```sh
signal-triage inspect fixtures/demo.js --kind js --local-model local-qa
```

The candidate vocabulary covers [T1027](https://attack.mitre.org/techniques/T1027/), [T1059.007](https://attack.mitre.org/techniques/T1059/007/) and [T1566.001](https://attack.mitre.org/techniques/T1566/001/). A suggestion must match a candidate supported by the card or be null. A validated lead goes to stderr. Failures keep the deterministic route. No model tools, automatic actions or arbitrary model text are accepted.

The local smoke run used [Qwen2.5 0.5B Instruct Q4_K_M](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/tree/9217f5db79a29953eb74d5343926648285ec7e67) with llama.cpp. An early call during startup fell back. Once ready, the model returned null on the JS demonstration and an inert attachment fixture. This verified the integration and abstention behavior only. Tests cover accepted and rejected hypotheses using mock responses.

## Threat model

| Concern | Control | Remaining exposure |
| --- | --- | --- |
| Parser resource failure | Byte ceilings, subprocess timeout, Linux CPU and address space limits, bounded part and node counts | The worker shares host privileges. Use external isolation for hostile input. |
| Instructions inside file strings | Only enums, numeric observations and fixed reason IDs enter the card | The three phrase checks are narrow and cannot establish prompt-injection resistance. Numeric metadata can still be sensitive. |
| Reuse of inspection authorization | Ed25519 challenge, single-use grant bound to the requested format and file digest, live account check | In-flight work may finish after revocation. Protect the host, administrator accounts and volume. |
| Misleading model output | Constrained vocabulary and independent routing | A valid hypothesis may still be wrong. Analysts own all decisions. |
| Audit compromise | Local WAL database, separate admin role, no raw files in the audit | Host admins can change records. Provision external evidence retention when necessary. |

## Development

Use a fresh Python 3.12 virtual environment. Install the package in that environment so the isolated interpreter can import the worker.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-build-isolation --no-deps .
ruff check .
ruff format --check .
mypy --strict
bandit -q -r triage scripts
python -m pytest -q
python scripts/evaluate.py
```

The last command runs only the bounded rejection controls. For the full datasets and their rights, follow [the protocol](docs/protocol.md). CI runs the regression suite, validates published ratios and SARIF, and exercises the Docker service through a restart. The real private files stay off CI and GitHub.

MIT license for this repository. Dataset and model licenses remain with their respective authors.
