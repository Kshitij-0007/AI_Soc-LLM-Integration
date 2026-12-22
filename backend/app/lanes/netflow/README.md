# NetFlow lane

## Offline family-diverse-v1 review

The 50,000 per-class cap retained 226,343 training flows. Three grouped
folds were used. The same five public evaluation files as the previous
benchmark yielded 45,326 supported flows. Accuracy reached 86.45%,
macro-F1 68.87% and correct attack family 9,100/14,851. Binary detection
was 62.08% with 1.28% false alarms. Keep this candidate offline.

| Family | Precision | Recall | Support |
|---|---:|---:|---:|
| Bot | 0% | 0% | 1 |
| Brute Force | unavailable | unavailable | 0 |
| DDoS | 97.32% | 26.26% | 7,337 |
| DoS | 92.84% | 84.32% | 1,307 |
| PortScan | 93.32% | 97.13% | 3,797 |
| Web Attack | 95.90% | 98.92% | 2,409 |

Reproduce from `backend` using the prepared public-100k captures and
an unused version. These captures have already informed model selection.

```powershell
$captures = "data/raw/netflow/real/public-100k"
python -m app.lanes.netflow.train --data "$captures/train" "$captures/train-2018" "$captures/iot-train" --test-data "$captures/test" "$captures/final" "$captures/iot-test" --version family-diverse-v1 --max-per-class 50000 --no-augment --cv-folds 3 --data-source "Public 100k capture split, training and test inventory in public-100k/sources.json"
```

One prediction per network flow. Owner: King.

## Accepted inputs

The parser detects the exporter from the header and converts it to the
canonical columns in `spec.yaml` (`adapters.py`):

| Exporter | Detected by | Notes |
|---|---|---|
| canonical CSV | `flow_duration_ms`, `dst_port` | this lane's own column names |
| CICFlowMeter (CIC-IDS2017, CSE-CIC-IDS2018) | `Flow Duration` + `Total Fwd Packets` / `Tot Fwd Pkts` | µs -> ms, payload -> IP bytes |
| Zeek `conn.log` (CSV, JSON lines, TSV) | `id.orig_h`, `id.resp_h`, `id.resp_p` | flags from `history` |
| nProbe NetFlow v9 (UQ NF-* datasets) | `IPV4_SRC_ADDR`, `L4_DST_PORT`, `IN_PKTS` | flags from `TCP_FLAGS` bitmask |
| UNSW-NB15 | `dur`, `spkts`, `dpkts`, `sbytes`, `dbytes` | no flags |

Other layouts must use the canonical names, otherwise the job fails with
`missing required columns: ...`.

To annotate a supported CSV with the active model's first-pass decisions, run
`python scripts/score_netflow_csv.py --data flows.csv --output predictions.csv`.
The output retains the flow columns and adds the predicted class, confidence
and probabilities. The command prints the model version, exporter and any
compatibility warnings. Ground-truth metrics cover rows with recognized labels.

## Features and version compatibility

The 30 version 2 behavioural features in `features.py` cover log sizes and duration, derived
rates, bytes per packet, direction shares, "no response", TCP flags seen,
protocol, port service group, and source context per 60 s (flows, distinct
destination IPs/ports, no-response share, same-port share, flows per pair).
No IPs, raw ports or timestamps. Missing values stay NaN (XGBoost handles
them natively).

Feature set 4 contains 35 numeric inputs. Version 3 added destination fan-in
and the previous same-pair gap within a minute. Version 4 adds the number and
fraction of peers with unanswered flows on the same destination port and the
inbound flow count for a destination and port. Every API upload and offline
evaluation uses the same feature builder. Reviewed version 2 and 3 vectors
remain usable with missing values for columns their original exporter omitted.

## Exporter-aware candidate R3, 6 December 2026

R3 fitted one XGBoost booster on 161,601 original examples. Of these, 93,535
had no usable minute context. Training included 66,084 explicit flow-only
examples derived from contextual flows, alongside the existing augmentation.
The training pool includes additional timestamp-free CICFlowMeter and nProbe
exports. The Tuesday CIC-IDS2017 capture belongs entirely to threshold
development. The development set also includes Zeek captures with and without
minute context and a separate March 1 CICFlowMeter capture.

The fixed threshold was 0.822759. On the February 28 public CIC-IDS2018
capture, R3 detected 1 of 713 attacks, missed 712, and flagged 11 of 8,238
benign flows. Binary accuracy was 91.92%. This capture tests detection of
infiltration, which has no native label among the seven model classes.
One embedded header was excluded. Of the 7,654 rows with feature signatures
absent from fitting and threshold development, 1 of 634 attacks was detected.
The reserved NF-BoT-IoT regression uses every fiftieth record from the original
600,100-row benchmark. R3 detected 2,641 of 11,728 attacks and flagged 31 of
274 benign flows on this fixed slice. Both comparisons use published labels.
The release gate rejected R3. The release and upload-scorer results are in
`outputs/evaluation/netflow-2026.12.06-r3/`.

Migration 005 adds per-family actual, detected, and correctly named counts
to new PostgreSQL review batches. Historical overall miss and wrong-family
counts are derived where the original detection counts exist. Automatic
retraining checks supported families against `NETFLOW_MIN_FAMILY_RECALL`
once the configured minimum number of verified examples is available.
Public capture checksums and roles are recorded in
`configs/netflow_exporter_captures.json`.

## First-pass evaluation of R2, 6 December 2026

The registry serves `public-10k-v1`. The GPU-trained replacement
`netflow-2026.12.06-r2` used 161,601 original rows plus 161,552 augmented
copies. Its 0.543339 alert threshold was fixed on IoT-23 development captures.
It failed 45 release criteria on the evaluation suite at training time.
Two separate capture samples acquired after the fit supply these first-pass
measurements. Both are historical public lab captures.

| Sample | Active model | Replacement | Denominator |
|---|---:|---:|---|
| CIC-DDoS2019 UDP, attacks detected | 0 | 6,650 | 6,650 attacks |
| CIC-IDS2017 Monday, false alerts | 381 (3.96%) | 400 (4.16%) | 9,620 benign flows |

On the M43 regression the replacement detected 10,985 of 10,987 attacks.
It detected 895 of 9,197 on M3. All 6,650 UDP rows and 9,111 Monday rows had feature signatures absent
from the fit and development sets. The candidate flagged 150 of those
9,111 benign rows (1.65%). The 92% per-capture accuracy and 1%
false-positive objectives remain unmet. The immutable local evaluation is in
`outputs/evaluation/netflow-2026.12.06-r2/`. Both new samples are now
reserved for regression. See the [release report](../../../../docs/netflow-release-2026-12-06.pdf)
for the data flow, ER diagram and per-capture evidence.

## Public 100k model

`public-100k-v1` uses 30 numeric features and seven labels. The source
checksums were verified for this fit. The trainer derived features per file and selected
100,000 distinct labeled feature rows without replacement (seed 42) from
11 training files. It drew from CIC-IDS2017, CSE-CIC-IDS2018 and
NF-ToN-IoT-v2. Labels with identical feature vectors are deduplicated
within class. Examples with unmapped labels are excluded. The sampler
splits its row budget across the available classes, and the trainer applies
inverse-square-root class weights. This changes the class proportions
relative to production traffic.

Three grouped validation folds within training selected 151 boosting
rounds via early stopping. The groups use five-minute capture blocks, or
row blocks for files missing timestamps. The saved booster is fitted on
all 100,000 selected examples. Five separate capture files supply the
45,326 mapped evaluation rows. Another 1,851 IoT records in those files
have unmapped attack families.

| Class | Training examples | Held-out examples | Held-out recall |
|---|---:|---:|---:|
| BENIGN | 28,940 | 30,475 | 83.8% |
| Bot | 323 | 1 | 0.0% |
| Brute Force | 5,553 | 0 | N/A |
| DDoS | 28,939 | 7,337 | 25.6% |
| DoS | 28,939 | 1,307 | 64.7% |
| PortScan | 1,986 | 3,797 | 99.7% |
| Web Attack | 5,320 | 2,409 | 99.2% |

On the same five held-out capture samples, accuracy moved from 75.40% to
76.00% and macro-F1 from 0.568 to 0.587 compared with the 10k model.
On 175,341 independent UNSW-NB15 flows, attack recall moved from 34.22%
to 34.69% and the benign false-positive rate fell from 8.88% to 7.60%.
The model missed 77,942 attacks there. The single held-out Bot example
and absence of Brute Force examples limit conclusions about those families.

The 100k fit uses labeled public lab captures. The bundled synthetic CSV
only exercises the upload pipeline. Public benchmark results can overstate
accuracy on a new network, particularly where exports omit endpoint
addresses or timestamps. Collect recent labeled captures before relying
on alert accuracy in a production network.

### Files and reproduction

Reproducing this historical baseline writes its booster to `models/netflow_model/public-100k-v1/model.json`.
The same folder contains evaluation metrics in `metrics.json` and training
class counts, feature ranges, fold scores and tree settings in
`train_stats.json`. The scorer uses the manifest, feature list and label
list to interpret the booster. PostgreSQL also serves registered metrics
through `GET /api/models`.

On a fresh checkout, these commands download pinned byte ranges, then
fit the 100k model. Each public sample's URL, SHA-256 and source byte
ranges are recorded in `data/raw/netflow/real/public-100k/sources.json`.

```powershell
$captures = "data/raw/netflow/real/public-100k"
python scripts/fetch_netflow_benchmark.py --output $captures --roles train train-2018 iot-train test final iot-test --training-block-bytes 1572864
python -m app.lanes.netflow.train --data "$captures/train" "$captures/train-2018" "$captures/iot-train" --test-data "$captures/test" "$captures/final" "$captures/iot-test" --version public-100k-v1 --max-per-class 0 --training-rows 100000 --no-augment --cv-folds 3 --data-source "11 pinned CIC-IDS2017, CSE-CIC-IDS2018 and NF-ToN-IoT-v2 training capture samples; input hashes in data/raw/netflow/real/public-100k/sources.json"
python scripts/register_models.py netflow public-100k-v1 --check-only
```

To reproduce the separate UNSW binary evaluation, use the binary evaluator
with the mirror's `test.csv` and `--label-column label`. The pinned URL,
SHA-256 and confusion counts appear under `external_binary` in the metrics.
