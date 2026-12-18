# Evidence and evaluation protocol

## Collect only authorized controls

Run from the checkout with development dependencies installed. Write all corpora outside the repository. The collector reads regular files and writes private hash-named copies and a manifest. It never runs the submitted files. Use a different empty destination per run. Keep these copies access restricted. Do not redistribute OS files, third-party messages or private manifests.

```powershell
python scripts/collect.py pe ../private/os C:\Windows\System32 --source "Windows system directory"
python scripts/collect.py js ../private/os "C:\Program Files\nodejs\node_modules\npm" --limit 300 --source "Installed npm distribution"
```

On Linux, or in Ubuntu on WSL from the same checkout, use the corresponding destination.

```sh
python3 scripts/collect.py elf ../private/os /usr/bin /usr/lib/x86_64-linux-gnu --source "Ubuntu system packages"
```

For email controls use the [Apache SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/readme.html). Check terms before use. Message copyrights remain with senders. Only the 20030228 hard ham and easy ham archives were used. Pass them in that order. The collector streams members in place and never extracts archive-provided paths.

```sh
python scripts/collect.py mime ../private/os ../private/hard.tar.bz2 ../private/easy.tar.bz2 --limit 500 --source "SpamAssassin 20030228 ham"
python scripts/evaluate.py --corpus ../private/os --isolated 25 --output ../private/controls.json
```

| Local archive | Published name | SHA-256 measured locally |
| --- | --- | --- |
| hard.tar.bz2 | 20030228_hard_ham.tar.bz2 | ce2ce67880643dbde65ea7f85bffbfe4417349c4bd80b6b0de56262ae6b0a9c9 |
| easy.tar.bz2 | 20030228_easy_ham.tar.bz2 | 2b7b65904bcfcc31d2b5f51946f2d261370b257402cbbd62930b46ab83367438 |

Each OS root is sorted then shuffled using a fixed sampling seed. Only distinct SHA-256 digests count within a cohort. Roots are visited in the specified order. System32 uses EXE and DLL files, Linux uses ELF magic. JS uses a recursive sample with a single npm tree. Skip symlinks, files under 64 bytes, and files over 4 MiB in these filesystem cohorts. The MIME cohort selects the first 500 distinct eligible messages from two historical sources. The measured sample includes 250 from each. Selection gives no guarantee of signer status, family independence, geographic representativeness or verified clean labels. [NSRL](https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl/about-nsrl/nsrl-0) membership alone would not establish benignness either.

The evaluation driver runs the parser **in process** for trusted controls to isolate parser and card time. Never point it at a hostile corpus. It separately times fresh workers on a subset. No performance measurement includes model latency, HTTP or a human reviewer. SHA-256 manifest digests identify the local selections. Other machines will have different files and timings.

## Counts and denominators

- Routine, review and abstain always sum to intake. On presumed-benign OS controls, false-review rate is reviews divided by routine plus reviews. Abstentions are reported separately. One example can be genuinely worth review even if its file is benign.
- Compare full numeric evidence, including a 256-bin byte frequency array, with the compact card. The reference and card use compact JSON. Count tokens with `cl100k_base` from tiktoken. Prime the tokenizer from a connected staging environment before an offline run. This comparison measures one particular omitted field. It is neither a raw model prompt comparison nor a bill reduction.
- Contract rejection tests use four families of incomplete or invalid records with 1,000 small variations each. These exercise four structural cases. A separate check truncates each real OS input to a 32-byte prefix. The first 25 per platform also run in child processes. These tests cover early rejection. They cannot establish resilience to every damaged header, decompression or parser bug.
- Run `python scripts/evaluate.py` without a cohort for CI rejection controls only. Twenty hand-written cases in `fixtures/benchmark_data.json` check routing regressions through pytest. They contribute no accuracy estimates.

## Independent historical feature experiment

Obtain only [EMBER2024 feature records](https://huggingface.co/datasets/joyce8/EMBER2024/tree/3d23efef7c0f0b702c5024400cfff4c3744a3832) named `ELF_test.zip` and `Win64_test.zip`. Keep each original archive intact. Review the [dataset paper](https://arxiv.org/abs/2506.05074), [project](https://github.com/FutureComputing4AI/EMBER2024) and data terms. Credit the authors. The script checks both archive digests, reads JSON lines directly and exports only aggregates.

```sh
OPENBLAS_NUM_THREADS=1 python -m scripts.metadata ../private ../private/metadata.json
```

Use the first four chronological weekly partitions as development and the final eight as holdout. Reject duplicate SHA-256s, empty distributions, wrong histogram dimensions and labels outside 0 and 1. Keep the first occurrence. Publish excluded counts. No official leaderboard comparison is valid with this new partition. Near relatives can span weeks. The labels are historical, prevalence is artificial, model probabilities are uncalibrated and false positives matter more in a low-prevalence queue.

The simple comparator uses file entropy at least 7.5. Fit one regularized logistic comparator on entropy and log size, then fit a second with normalized byte counts added. Standardize on the development portion and clip standardized inputs. Use 180 fixed gradient updates and a zero-logit threshold. No family, behavior, vendor detections, hash, submission time or ATT&CK tags enter the feature matrix. Neither experiment loads malware files or tests the parsing of malware. Neither classifier takes part in CLI routing. An improvement in recall can substantially increase the cost of investigation.

## Release evidence

The public reports contain aggregate measurements only. The optional local model is out of scope for these accuracy figures. To validate SARIF against the pinned OASIS revision and independently recalculate the published ratios, download the schema in the CI workflow and run `python -m scripts.validate schema.json`. To regenerate the terminal GIF, supply a monospace font to `python -m scripts.render_demo /path/to/font.ttf` after installing the CLI. The GIF renders actual CLI output with illustrative timing.
