# Windows SIEM / EDR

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
