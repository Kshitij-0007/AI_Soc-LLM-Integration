# Windows SIEM / EDR

## Windows channel adaptation in 1.12.0

Offline candidate only. The detector stays fixed. Ten family rounds use
pooled signals, followed by 20 rounds with 319 new attack windows and
193 Security-only views of training windows. The update uses 1,241 historical
patterns to limit changes to existing predictions.

The [Atomic EVTX archive](https://github.com/arniki/atomic-evtx/tree/8de5fa8f158b4d72d1e3c6f07053162c90ee6238)
contains Windows lab recordings. Use the filtered JSON recordings under
`attacks_by_category_atomic_removed`, with the category as the scenario label.
Group by host and five-minute interval, excluding five windows with conflicting
techniques or labels. Reserve T1528, T1606, T1003, T1562, T1006, T1574, T1140,
T1553, T1222, T1072, T1136 and T1505 within this archive. The normalized
training and held-out CSVs contain 26,809 and 8,671 events respectively.
Earlier corpora may include those techniques.

On 109 reserved attack windows, both versions alerted on 95. Correct families
rose from 13 to 45 (41.28%). Five-label macro F1 was 0.238. There were no
benign controls, so the false positive rate is unknown. Recall was 3/28 for
Credential Access, 40/67 for Defense Evasion, 0/3 for Lateral Movement and
2/11 for Persistence. Credential Access and Lateral Movement regressed.
Do not promote this candidate or reuse this split as a fresh test.

Run from backend with the prepared exports and an unused output version.
The second command displays the saved evaluation separately.

```powershell
$d = "data/datasets/siem_windows_v2"
python -m app.lanes.siem_edr.adaptation --base-version 1.11.0 --version 1.12.0 --data "$d/train" --development "$d/development" --history "$d/splunk_training_context.csv" "$d/hayabusa_training_context.csv" "$d/splunk_frozen_history.csv" "$d/splunk_external_context.csv" --incoming "$d/atomic_train.csv"
python -m app.lanes.siem_edr.release --version 1.12.0 --show independent
```

## Rebuilt family trees in 1.11.0

**Offline candidate.** The first 150 rounds of 1.10.1 still decide whether
to alert. The trainer replaces the remaining 330 rounds with 60 shallow
rounds for the four attack families. The same 151 behavioral columns feed
one XGBoost booster. No threshold or input contract changed.

The trainer compares the 1,627 attack windows at float32 precision. It
excludes all 273 windows whose feature vectors carried conflicting family
labels and 113 additional duplicates. It fits 1,241 distinct patterns,
weighted by recording and class frequency. The 388 Defense Evasion, 357
Persistence, 288 Credential Access and 208 Lateral Movement examples come
from the original training split and four reviewed replay exports.
Only training uses this filter. Evaluation includes sparse and repeated
windows after excluding overlaps with earlier captures.

The following four attack sets informed model selection. Counts show correct
families, including missed alerts in the denominator. Treat these scores
as development results.

| Reviewed set | 1.9.0 | 1.10.1 | 1.11.0 |
|---|---:|---:|---:|
| Splunk separate techniques | 44/190 | 48/190 | 62/190 |
| Splunk earlier test | 18/35 | 20/35 | 18/35 |
| Splunk comparison | 20/53 | 16/53 | 16/53 |
| Hayabusa | 26/55 | 23/55 | 25/55 |
| Total | 108/333 | 107/333 | 121/333 |

All three detected 303/333. On those same 333 windows, family macro-F1
increased from 28.3% in 1.10.1 to 35.3% in 1.11.0. On the 107-window
development set, correct decisions rose from 65 to 66. A separate reviewed
mixed split fell from 125 to 120 correct out of 157, with six false alarms
on 83 benign windows in both versions. That split removes training and
development overlaps and repeated host-time keys from the two mixed folders.

### Separate Windows test

After freezing the booster, a further eight [Splunk Windows recordings](https://github.com/splunk/attack_data/tree/1ab5319331778dda9070637eb5221225dfec853b/datasets/attack_techniques)
yielded 2,889 events in 20 windows. Seven host-time keys overlapped earlier
data when comparing timestamps at matching precision. The remaining 1,949
events spanned 13 windows. All three versions flagged six and assigned the
correct family to zero. Seven windows carried Defense Evasion scenario
labels and six carried Lateral Movement. Background activity can inherit
scenario labels. The sample has no benign controls and no examples from the
other two families. Do not activate this build.

The initial extraction included a Linux event, collapsed repeated events
and missed rendered message fields. It scored 0/14 families. The corrected
comparison uses the same frozen models and preserves repeated events.
CSV and JSONL inputs can provide an English Windows `Message` field for
coarse process, parent and destination port categories. Structured fields
take precedence for the same key. Raw messages never enter the feature matrix.
The local reports are under `outputs/evaluation/siem_edr/1.11.0/`.

From `backend`, use the prepared local captures and an unused version to
repeat training. The review JSON is separate from the release checks.

```powershell
$corpus = "data/datasets/siem_windows_v2"
python -m app.lanes.siem_edr.refinement --base-version 1.10.1 --version 1.11.0 --rebuild-families --data "$corpus/train" --development "$corpus/development" --replay "$corpus/splunk_training_context.csv" --family-replays "$corpus/hayabusa_training_context.csv" "$corpus/splunk_frozen_history.csv" "$corpus/splunk_external_context.csv"
python scripts/register_models.py siem_edr 1.11.0 --check-only
python -m app.lanes.siem_edr.release --version 1.11.0 --show benchmark
python -m app.lanes.siem_edr.release --version 1.11.0 --show independent
```

## Family classification review for 1.10.1

**Keep this candidate offline.** The first 150 XGBoost rounds still decide
whether to alert. The additional 40 rounds on top of 1.9.0 optimize the
conditional probabilities of the four attack families. Training uses 1,627
attack windows with inverse square-root weighting by recording and family.
Thirteen new features combine related audit events within a host window.
All 151 features are available to the additional trees. A trial limited to
the new features got only 37/190 families right and was discarded.

Training used the original windows and four reviewed Splunk and Hayabusa
exports. The old 366-window Splunk evaluation is now training data.
The tests below informed model selection. None is a fresh release estimate.

| Reviewed attack windows, correct family | 1.9.0 | 1.10.1 |
|---|---:|---:|
| Splunk separate techniques | 44/190 | 48/190 |
| Splunk earlier test | 18/35 | 20/35 |
| Splunk comparison | 20/53 | 16/53 |
| Hayabusa | 26/55 | 23/55 |
| Total | 108/333 | 107/333 |

For the [Splunk technique recordings](https://github.com/splunk/attack_data/tree/1ab5319331778dda9070637eb5221225dfec853b/datasets/attack_techniques),
35 recording digests were absent from the supplied references. Three of 193
host windows overlapped previously seen data. Both models detected 171/190
retained attack windows. Macro-F1 rose from 18.29% to 19.61%. The scenario
labels can include unrelated activity. There were no benign controls.

| Family | Precision | Recall | Correct / actual |
|---|---:|---:|---:|
| Credential Access | 0% | 0% | 0/4 |
| Defense Evasion | 86.36% | 42.70% | 38/89 |
| Lateral Movement | 7.41% | 12.50% | 4/32 |
| Persistence | 17.14% | 9.23% | 6/65 |

On the 107-window mixed development set, accuracy rose from 60/107 to
65/107, with four false alarms on 48 benign windows. The release check
requires at least 90% precision and recall for every attack family,
92% overall accuracy and at most 1% benign false alarms.

From `backend`, inspect the stored report or verify compatibility. The
model, normalized captures and evaluation JSON are local and ignored by Git.

```powershell
python -m app.lanes.siem_edr.release --version 1.10.1 --show benchmark
python scripts/register_models.py siem_edr 1.10.1 --check-only
```

To reproduce training in a checkout with the parent and prepared captures,
use an unused destination version.

```powershell
$corpus = "data/datasets/siem_windows_v2"
python -m app.lanes.siem_edr.refinement --base-version 1.9.0 --version 1.10.1 --data "$corpus/train" --development "$corpus/development" --replay "$corpus/splunk_training_context.csv" --family-replays "$corpus/hayabusa_training_context.csv" "$corpus/splunk_frozen_history.csv" "$corpus/splunk_external_context.csv"
```

## Context update and independent test for 1.9.0

**Keep 1.9.0 offline.** The candidate detected 33 of 35 attack windows and
classified 18 of their families correctly. It missed every Lateral Movement
family label. The 12 recordings carry scenario labels. Background events
can inherit a family label. This test includes no benign recordings or
Credential Access examples.

| First pass on the same 35 five-minute windows | 1.8.0 | 1.9.0 |
|---|---:|---:|
| Attacks detected | 33/35 | 33/35 |
| Correct family | 17/35 | 18/35 |
| Macro-F1 across represented families | 44.96% | 38.15% |
| Defense Evasion recall | 12/20 | 14/20 |
| Lateral Movement recall | 1/7 | 0/7 |
| Persistence recall | 4/8 | 4/8 |

The 1.9.0 booster retains the first 150 detection rounds and the existing
138-feature order. The 60 added rounds split only on optional Windows context.
Older [Splunk recordings](https://github.com/splunk/attack_data/tree/b9dd4333b240f17a61eebbb5dc0c1ff3c66f2237/datasets/attack_techniques)
were reprocessed for optional categories. These 72 recordings yielded 3,111
events and 320 windows. Recognized context was available in 103 windows,
including just two Lateral Movement windows. Missing-context windows penalize
changes to existing family scores. The development accuracy stayed at
60/107 with 4/48 benign alerts. Reviewed Splunk comparisons informed the
choice of update size.

The [test revision](https://github.com/splunk/attack_data/tree/1ab5319331778dda9070637eb5221225dfec853b/datasets/attack_techniques)
uses separate scenario directories. Previously seen recording hashes,
conflicting family labels and overlapping host and time keys were excluded.
The 19,343 remaining events produced 35 windows. In the release checker,
32 of those windows had feature vectors absent from the supplied references.
The candidate classified 17 of those 32 correctly. Some older inventories
preserve hashes without host and time metadata, so independence cannot be
established for every historical window.

Run from `backend` with the prepared local captures. These normalized
CSVs and model artifacts are ignored by Git. The release report is stored
in `outputs/evaluation/siem_edr/1.9.0/release.json`.

```powershell
python -m app.lanes.siem_edr.release --version 1.9.0 --show release
python scripts/register_models.py siem_edr 1.9.0 --check-only
```

To reproduce the fit, skip the first Python command if 1.9.0 exists.
Use every original refinement input and repeat `--prior` for each previously
examined capture. The checker rejects repeated recording digests even if
an export changes the host or timestamp.

```powershell
$corpus = "data/datasets/siem_windows_v2"
python -m app.lanes.siem_edr.refinement --base-version 1.8.0 --version 1.9.0 --data "$corpus/train" --development "$corpus/development" --replay "$corpus/splunk_frozen_history.csv" --context-only
python -m app.lanes.siem_edr.release --version 1.9.0 --compare-version 1.8.0 --training "$corpus/train" --development "$corpus/development" --data "$corpus/splunk_frozen_test.csv" --refinement-data "$corpus/hayabusa_training.csv" "$corpus/hayabusa_training_context.csv" "$corpus/splunk_training_context.csv" "$corpus/splunk_frozen_history.csv" --prior "$corpus/splunk_comparison_context.csv" --prior "$corpus/splunk_external_context.csv" --prior "$corpus/hayabusa_holdout_context.csv" --prior "$corpus/fresh" --prior "$corpus/independent" --prior "$corpus/evtx_reserved.csv"
```

## Offline evaluation of 1.8.0

Keep 1.8.0 offline. It missed the release thresholds and classified one fewer
attack window correctly on the final Splunk test. The mixed benchmark was
used to select the configuration. Treat its improvement as a development result.

| Measure | 1.6.0 | 1.8.0 |
|---|---:|---:|
| Mixed benchmark accuracy, 156 windows | 79.49% | 80.13% |
| Mixed benchmark five-class macro-F1 | 0.587 | 0.592 |
| Correct family on 73 benchmark attacks | 47 | 48 |
| Attack detections and benign false alarms | 73/73 and 6/83 | 73/73 and 6/83 |
| Reviewed Hayabusa, correct family | 26/55 | 26/55 |
| Reviewed Splunk, correct family | 13/53 | 13/53 |
| Reviewed EVTX, correct family | 3/730 | 4/730 |
| Final Splunk, attacks flagged | 321/366 | 321/366 |
| Final Splunk, correct family | 79/366 | 78/366 |
| Final Splunk, macro-F1 over four attack families | 0.180 | 0.193 |

| Class | 1.8.0 benchmark recall | Final Splunk correct, 1.6.0 | Final Splunk correct, 1.8.0 |
|---|---:|---:|---:|
| BENIGN | 77/83 | unavailable | unavailable |
| Credential Access | 4/9 | 10/43 | 13/43 |
| Defense Evasion | 13/22 | 51/222 | 46/222 |
| Lateral Movement | 30/39 | 1/59 | 4/59 |
| Persistence | 1/3 | 17/42 | 15/42 |

The final [Splunk scenarios](https://github.com/splunk/attack_data/tree/b9dd4333b240f17a61eebbb5dc0c1ff3c66f2237)
cover 3,865 events in 133 recordings. They were scored after freezing the
candidate. The split excludes known Splunk recording hashes, scenario
directories and available host/time keys. Some historical training records
have only file digests. In 119 windows the original 109 features match
a training example. These public lab scenarios provide no benign controls.
Their labels apply to recordings, so unrelated background events can inherit
the scenario label. Confidence fell below 0.5 in 41.3% of the final windows.
In the [EVTX review](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack/tree/474856008f037ccd42753f02a631b42690195829),
one application log produced 672 windows, all assigned the wrong family.
For the next evaluation, reserve new captures with verified five-minute labels
and benign traffic from the same hosts.

### Training and verification

Feature set 5 adds 29 counts for optional process and parent groups, path
categories, service port groups and signing status. CSV and Winlogbeat JSONL
use the same mapping. Only category counts enter the model. Missing context
produces zeros. Normalized exports may supply pipe-separated category names
in `audit_context`. Unknown or repeated tokens invalidate that event's summary.

The first 150 detection rounds stay fixed. Five more activity rounds used
753 attack windows and 262 masked training views. Of 349 windows from 86
additional Splunk recordings, 161 passed the activity filters for duplicate,
contradictory or sparse examples. A separate 30 rounds in the same booster
use only context features. This step uses the full 349 windows plus 191
Hayabusa windows. Only 222 contain recognized context. The remaining windows
penalize prediction changes when context is missing. The final model contains
380 rounds and 138 features.

From `backend`, inspect the saved comparisons or score the CSV directly.
Use `--show field`, `--show splunk` and `--show evtx` for the earlier reviews.

```powershell
$corpus = "data/datasets/siem_windows_v2"
python -m app.lanes.siem_edr.release --version 1.8.0 --show benchmark
python -m app.lanes.siem_edr.release --version 1.8.0 --show external
python scripts/score_file.py siem_edr "$corpus/splunk_external_context.csv" --version 1.8.0
python scripts/register_models.py siem_edr 1.8.0 --check-only
```

The last command verifies artifact compatibility only. Development metrics
are in `models/siem_edr/1.8.0/metrics.json` (60/107 correct). Comparisons,
recording inventories, digests and confusion matrices are in
`outputs/evaluation/siem_edr/1.8.0/benchmark.json`. Both are local files.
The following command reproduces the fit when the destination is absent.

```powershell
python -m app.lanes.siem_edr.refinement --base-version 1.6.0 --version 1.8.0 --data "$corpus/train" --development "$corpus/development" --replay "$corpus/hayabusa_training_context.csv" --supplement "$corpus/splunk_training_context.csv"
```

For a new release evaluation of 1.8.0 include
`--refinement-data "$corpus/hayabusa_training.csv" "$corpus/hayabusa_training_context.csv" "$corpus/splunk_training_context.csv"`.
The release checker verifies replay and supplement hashes from the manifest
and excludes their host windows. Continue excluding older Splunk training
scenarios by source inventory when preparing new tests.

## Previous offline candidate 1.6.0

Run these commands from `backend`. The first two read saved, artifact-verified
comparisons. The last command runs the predictor on a labeled attack recording.

```powershell
python -m app.lanes.siem_edr.release --version 1.6.0 --show benchmark
python -m app.lanes.siem_edr.release --version 1.6.0 --show field
python scripts/score_file.py siem_edr data/datasets/siem_windows_v2/hayabusa_holdout.csv --version 1.6.0
```

One booster uses the original 150 detection rounds. The new 30 family rounds
bring its total to 345. The 63 original inputs remain in order. Feature set 4
appends 46 channel-specific event counts, timing and activity measures. For
example, it separates registry object and value events, ticket requests,
service changes and PowerShell logging, then measures bursts and gaps.

The last fit used 401 original attack windows and 191 windows reconstructed
from the training side of the [Hayabusa sample archive](https://github.com/Yamato-Security/hayabusa-sample-evtx/tree/0845333ecb4afcf64c55c6e10946383f168f308c).
It also used 234 training-only copies with optional logon and process fields
masked. Recording size and class frequency affect sample weights. The
recording digest never enters the prediction matrix. The replay CSV requires
the usual labeled fields plus a `recording` column containing the SHA-256 of
the source EVTX. Training and holdout recordings must remain separate.

| Reused evaluation | 1.5.0 | 1.6.0 |
|---|---:|---:|
| Development accuracy, 107 windows | 55.14% | 56.07% |
| Five-class accuracy, 156 benchmark windows | 78.85% | 79.49% |
| Benchmark macro-F1 | 0.581 | 0.587 |
| Correct family, 73 benchmark attacks | 46 | 47 |
| Correct family, 55 Hayabusa attack windows | 23 | 26 |
| Hayabusa macro-F1, attack classes only | 0.337 | 0.419 |

The main benchmark had 73/73 attacks flagged and 6/83 benign windows flagged
in both versions. Recall for 1.6.0 was 77/83 benign, 4/9 Credential Access,
13/22 Defense Evasion, 29/39 Lateral Movement and 1/3 Persistence.
Image loads per process fell outside the training reference range in 39.7%
of these windows. The Hayabusa replay flagged 46/55 attacks on both versions.
Reading the pinned recordings using evtx 0.17.0 and grouping by host and
SystemTime yielded 55 evaluation windows from 1,541 events. Compare the two
models on this same replay, separately from the earlier 53-window report.
These results informed candidate selection. A new independent evaluation
is still required for release. The existing release checks remain in effect.

To repeat the refinement with the local normalized captures, use a new version
directory. The trainer refuses to overwrite saved models.

```powershell
$corpus = "data/datasets/siem_windows_v2"
python -m app.lanes.siem_edr.refinement --base-version 1.5.0 --version 1.6.0 --data "$corpus/train" --development "$corpus/development" --replay "$corpus/hayabusa_training.csv"
python scripts/register_models.py siem_edr 1.6.0 --check-only
python -m pytest -q tests/lanes/test_siem_edr.py app/lanes/siem_edr/test_refinement.py
```

Development metrics are in `models/siem_edr/1.6.0/metrics.json`. The comparison,
class matrices, source assignments and digests are in
`outputs/evaluation/siem_edr/1.6.0/benchmark.json`. Models, results and
normalized data are local, Git-ignored files.

## Input contract

The lane scores one host per five-minute UTC window. CSV and JSON Lines exports require a timestamp, computer name and numeric Windows event ID. A channel such as Security or Microsoft-Windows-Sysmon/Operational disambiguates event IDs. The parser recognizes flat Windows exports and nested Winlogbeat JSON. A source IP can be attached to a result when the window contains one identified address. Host names, raw IPs, timestamps, labels and filenames are excluded from the predictor inputs.

XGBoost estimates probabilities for BENIGN, Credential Access, Defense Evasion, Lateral Movement and Persistence. Features include event volume and diversity, time span, and counts of logons, credential validation, process, registry, service, task, file and audit events. Labels are optional at scoring time. For training, all events in a host window must carry the same label. Malformed required values fail the file with a validation error.

## Training and scoring

Run from `backend/` with the project dependencies installed. Data preparation uses Windows Event Log Reader. Training and scoring use the resulting portable CSVs.

```powershell
python scripts/fetch_siem_events.py
python -m app.lanes.siem_edr.train --data data/datasets/siem_windows_v1/train --holdout data/datasets/siem_windows_v1/holdout --version 1.0.1
python scripts/register_models.py siem_edr 1.0.1 --check-only
python scripts/score_file.py siem_edr app/lanes/siem_edr/samples/valid_sample.csv --version 1.0.1
```

The bundled CSV is a synthetic format example. Replace its path to score another capture. Training uses a new version name for each fit. For supervised retraining, provide labeled training captures and a separate labeled holdout. Each file represents one capture. The trainer detects repeated files, excludes overlapping training host/time windows and checks coverage of every class.

## Evidence and limits

Attack recordings come from four tactic directories in [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/tree/4ceed2f4706daf601c212a8f91c113dd85349a2c). Each selected capture has a publisher scenario label. Ordinary activity can occur in an attack recording. The [Nextron Windows baseline](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.5) supplies benign lab activity. The fetcher verifies attack capture Git blob IDs, splits files by digest, and saves only normalized telemetry and a source inventory. Benign training and validation use different Windows recordings. These benchmark results measure recognition of recorded scenarios; operational accuracy requires independent reviewed traffic from the intended exporter.

Metrics, class order and confusion matrix are in `models/siem_edr/1.0.1/metrics.json`. For a later API deployment, include `siem_edr` in `ENABLED_LANES` alongside `netflow`, start the API to seed the lane and taxonomy, and register the accepted model with `python scripts/register_models.py siem_edr 1.0.1 --activate`. The existing automatic PostgreSQL feedback watcher is NetFlow-specific.

## Measured results for 1.0.1

The model fit 293 host windows from 114 capture files (186,872 raw training events before aggregation and exclusions). The development evaluation contained 64 windows from 32 files. A separate frozen-model check used eight OTRF Windows attack-scenario recordings and the Security log from a Nextron Windows Server domain controller. Each source file was scored as its own capture. The 48,241 events produced 43 host windows. No external host/time window matched the training or development windows.

| Measure | Development | Independent recordings |
| --- | ---: | ---: |
| Five-class accuracy | 48.44% | 53.49% |
| Macro-F1 | 0.361 | 0.233 |
| Attack-window detection | 39/41 | 7/18 |
| Benign windows flagged | 1/23 | 4/25 |
| Credential Access correctly named | 2/5 | 1/5 |
| Defense Evasion correctly named | 0/19 | 0/2 |
| Lateral Movement correctly named | 5/14 | 1/6 |
| Persistence correctly named | 2/3 | 0/5 |

The candidate failed the release checks. The independent recordings are public laboratory scenarios, and the domain-controller baseline covers one security channel. These small samples support offline comparison. Correct family attribution on operational traffic remains unverified.

To reproduce the external check from the backend directory, the optional EVTX reader is needed only to prepare the archived validation data.

```powershell
python -m pip install evtx==0.17.0
python scripts/fetch_siem_events.py --external
$corpus = "data/datasets/siem_windows_v1"
python -m app.lanes.siem_edr.release --version 1.0.1 --data "$corpus/external" --training "$corpus/train" --development "$corpus/holdout"
python scripts/register_models.py siem_edr 1.0.1 --check-release
```

The release check and activation path require 92% five-class accuracy, at least 90% recall for every attack family and at most 1% benign false alarms on both evaluations. The independent report binds the results to the evaluated artifact using SHA-256. The check exits with a failure for this version. See the [OTRF capture repository](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows) and [benign capture release](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5).

## Expanded Windows training

Version 1.1.0 adds Windows 11 benign activity and additional OTRF Windows host
recordings. The fresh evaluation uses separate scenario archives and a Windows
Server Azure baseline. Capture roles are assigned before fitting. Packet-only
archives are excluded. Previous field-test recordings are now development inputs.
The fetcher hard-links the original normalized captures and adds new telemetry.
Training weights a long recording less per window within its family and excludes
overlapping development windows, conflicting labels and exact window repeats.

The additional features describe audit activity, Kerberos tickets, WMI, process
and file events, logon types and the share of events in each behavioral group.
The scorer can use logon type and process-access target information when present.
Capture filenames, host identities and scenario labels do not enter the feature
matrix. The previous model can still score its original feature columns.

From the backend directory, with the v1 corpus prepared and the optional
EVTX reader installed, run:

```powershell
python scripts/fetch_siem_expanded.py
$corpus = "data/datasets/siem_windows_v2"
python -m app.lanes.siem_edr.train --data "$corpus/train" --holdout "$corpus/development" --version 1.1.0
python -m app.lanes.siem_edr.release --version 1.1.0 --data "$corpus/fresh" --training "$corpus/train" --development "$corpus/development" --compare-version 1.0.1
```

The release report compares both frozen models on identical host/time windows
after filtering overlaps with training and development. Correct family on
attacks counts misses and wrong-family alerts as errors. Publisher tactic
labels apply to recording scenarios, including incidental background events.

### First-pass results for 1.1.0

The training partition contained 2,423,159 events across 178 recordings.
After aggregation and exclusions, 561 labeled five-minute host windows
contributed to the fit. Development used 41 separate recordings and 107
windows. Five-class accuracy on development was 57.01%, with 93.22% attack
detection and 6.25% benign false alarms.

The fresh partition contained 17 recordings and 1,572,809 events. Three
host/time windows overlapped prior data. The remaining 96 windows spanned
16 recordings and 1,560,531 events. All 96 had feature vectors absent from
the training and development sets. Both frozen versions scored these windows.

| Fresh-window measure | 1.0.1 | 1.1.0 |
| --- | ---: | ---: |
| Five-class accuracy | 36/96 (37.50%) | 69/96 (71.88%) |
| Attack windows flagged | 5/34 (14.71%) | 33/34 (97.06%) |
| Attack windows assigned the correct family | 4/34 (11.76%) | 14/34 (41.18%) |
| Benign windows flagged | 30/62 (48.39%) | 7/62 (11.29%) |
| Macro-F1 | 0.156 | 0.466 |

Correct-family recall was 2/8 for Credential Access, 5/7 for Defense Evasion,
6/16 for Lateral Movement and 1/3 for Persistence. Seven Lateral Movement
windows were labeled Credential Access. The release check rejected 1.1.0.
The fresh benign windows come from one Windows Server recording, and the
attack-family labels describe publisher scenarios. These limits matter when
interpreting the small number of independent recordings.

The confusion matrices, per-class precision and recall, artifact digests and
capture counts are in `outputs/evaluation/siem_edr/1.1.0/release.json`.

## Family refinement (1.3.0)

Run `python -m app.lanes.siem_edr.release --version 1.3.0 --show benchmark`
from the backend directory to display the saved comparison. Use the shared
scorer for inference. The first 150 rounds determine the alert and benign
probability. The remaining 150 rounds refine family margins within the same
booster. The scorer distributes attack probability across those families.
Use the returned decision because an alert can split its probability among
several families. Direct booster argmax bypasses this decision rule.

`train.refine_families` accepts a base artifact, a labeled FeatureFrame with
capture groups, and the additional round count. The fit used 401 original
attack windows plus 995 Splunk windows. Training balanced recording lengths
and class counts. Round selection used the 107 development windows.

On the reused 156-window benchmark, five-class accuracy was 77.56% and
macro F1 was 0.567. Recall was 77/83 benign, 4/9 Credential Access, 13/22
Defense Evasion, 26/39 Lateral Movement and 1/3 Persistence. The previous
model got one more Lateral Movement window right. The candidate is offline.

Splunk results use five grouped folds. Scenarios sharing a host window stayed
together. Each fold selected its own round count using development data.
The held-out predictions correctly named 278/995 attack windows, including
278/605 flagged windows. The final booster used all Splunk windows, so these
recordings must be excluded from future independent release tests. Their
labels describe entire scenarios and there are no benign controls.

## Attack detector (BENIGN vs ATTACK)

From `backend/` with the virtual environment active:

```bash
python -m app.lanes.siem_edr.detect train
python -m app.lanes.siem_edr.detect test
python -m app.lanes.siem_edr.detect test --recordings
python -m app.lanes.siem_edr.detect test --data data/datasets/siem_web_v1/test
```

This model only separates attacks from benign activity. It does not name the
attack family, is not registered with the API, and is written to
`outputs/evaluation/siem_edr/detector`. `test` uses a stratified random 70/15/15
row split, the protocol of the CIC-IDS2017 experiment. Windows from one recording
can be on both sides of that split, so the report also prints five-fold results
with whole recordings held out. That figure is the better estimate for new hosts.
The recipe was chosen on the recording-held-out folds, so it is slightly
optimistic. `siem_web_v1/test` was not used for fitting or selection. It contains
attacks only and measures detection rate, not false alarms.

Benign data comes from seven Nextron lab recordings and attacks from other labs,
so part of the separation can reflect the lab setup. Benign recall on an unseen
host is the main weakness.
