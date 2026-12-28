# Cloud Entity · AWS CloudTrail

## Cloud Entity 1.13.0

Offline candidate. The `cloud-11` feature set keeps 55 inputs. During
mixed storage activity, a single permission check or account change
provides weaker evidence. Three focused features distinguish that pattern
from explicit grants, repeated access changes, inventory-heavy windows
and repeated denials. Previous models retain their original columns.
The training split and the 4,784 training rows including replay views
are unchanged. The five grouped folds and the final fit use trees of depth
three to reduce reliance on combinations specific to individual lab scenarios.
The median best iteration count was 67 rounds.

| Reviewed evaluation | 1.11.0 | 1.13.0 |
|---|---:|---:|
| Adeoye study, benign alerts | 903/1,550 | 273/1,550 |
| Adeoye study, attack windows detected | 22/57 | 19/57 |
| AWS lab, attack recordings detected | 46/75 | 48/75 |
| AWS lab, correct family present | 41/75 | 43/75 |
| AWS lab, controls flagged | 9/75 | 10/75 |
| Flaws, attacks detected | 676/796 | 706/796 |
| Flaws, correct attack family | 665/796 | 667/796 |

The separate mixed benchmark stayed at 8/14 attacks detected, 6/14
correct families, one false alarm in 600 benign windows and 69.50%
macro F1. Flaws has only two attack families and seven benign windows.
Adeoye uses generated benign traffic and simulated attacks. Its public
files were checked against the earlier SHA-256 values and kept out of
training. The study informed the feature changes. These are development
comparisons and the release checks still fail.

Run from `backend` with prepared data and an unused destination version.
Reports are under `outputs/evaluation/cloud_entity/1.13.0/` in
`paired.json`, `replay.json` and `study_replay.json`.

```powershell
$d = "data/datasets/cloud_entity"
python -m app.lanes.cloud_entity.train --data "$d/train.csv" --holdout "$d/holdout.csv" --paired --archive "$d/aws_logs_redacted.zip" --inventory "$d/challenge.csv" --all-families --version 1.13.0
python -m app.lanes.cloud_entity.paired --archive "$d/aws_logs_redacted.zip" --version 1.13.0 --compare-version 1.11.0
python -m app.lanes.cloud_entity.release --training "$d/train.csv" --holdout "$d/holdout.csv" --version 1.13.0 --compare-version 1.11.0 --prior "$d/challenge.csv" --prior "$d/followup.csv" --prior "$d/independent.csv" --data "$d/flaws_context.csv" --replay
```

## Cloud Entity 1.11.0

Offline only. The new model uses 55 inputs. It counts permission and
configuration inventory requests, including Get APIs, separately from writes.
The original grouped training split and 4,784 rows are unchanged. Expanding
the control set reduced development recall and was discarded. Grouped macro-F1
was 93.02%. On the reviewed 614-window benchmark the model detected 8/14
attacks, up from 7/14. Correct family remained 6/14 and false alarms 1/600.
Macro-F1 fell from 70.67% to 69.50%.

For an independent check we used the raw AWS simulations and generated benign
workload from [Adeoye's study](https://github.com/24146358/cloudtrail_attack_benign_dataset/tree/cbee0d05b4259054beaa38615e400f27a66037eb).
We joined the raw JSON files to their published attack and benign keys by
event ID and scored unlabeled windows. The 12,129 events include four extra
benign records compared with the study's model subset. No IDs or principals
overlap the six prior CSVs. Related Stratus techniques occur in training.
Redacted lab IDs cannot independently establish principal separation.

| Full study capture | 1.10.0 | 1.11.0 |
|---|---:|---:|
| Attack windows flagged | 21/57 | 22/57 |
| Benign windows flagged | 910/1,550 | 903/1,550 |
| Binary accuracy | 41.13% | 41.63% |

Six windows mix exercises. In a separate diagnostic we isolated 13 scenarios
with corresponding families by their published scenario keys. Both models
matched Discovery 1/5, Exfiltration 4/4, Impact 0/1 and Persistence 3/4
windows. Scenario intent is weak supervision. The model fails release checks.
The next training source should cover ordinary administrator activity from
different accounts. Keep this study out of training.

Results, file hashes and mappings are in
`outputs/evaluation/cloud_entity/1.11.0/independent_study.json`.
Use `--version 1.11.0` for the historical cloud-10 candidate. Training
with `--all-families` now builds cloud-11.

## Cloud Entity 1.10.0 baseline

**Offline candidate for independent testing.** The registry is unchanged.
Use `--version 1.10.0` explicitly. From `backend`, score a new file without
writing events to the database, or evaluate one with labels.

```powershell
$d = "data/datasets/cloud_entity"
python scripts/score_file.py cloud_entity "$d/new.csv" --version 1.10.0
python -m app.lanes.cloud_entity.train --evaluate --data "$d/new.csv" --version 1.10.0
```

Replace `new.csv` with the actual file. For an independent comparison the
file must have unique event IDs, complete labels and new principals.
Run the following with all reviewed captures available locally.

```powershell
python -m app.lanes.cloud_entity.release --training "$d/train.csv" --holdout "$d/holdout.csv" --version 1.10.0 --compare-version 1.9.0 --prior "$d/challenge.csv" --prior "$d/followup.csv" --prior "$d/independent.csv" --prior "$d/flaws_context.csv" --data "$d/new.csv" --check-release
```

One five-class XGBoost model scores 54 behavioral inputs. It distinguishes
resource enumeration from changes to access, recovery and data sharing.
The inputs include attempts as well as successful changes. A detected
operation does not establish that it succeeded. Earlier events contribute
to the same principal's six-hour history before replay labels are filtered.
Only homogeneous attack windows enter replay. Additional families contribute
four Exfiltration, three Persistence and one Impact window.

The 4,784 training rows comprise 2,515 original windows, 379 paired lab windows,
949 full challenge windows and 941 sparse Discovery views. The two views stay
in the same principal fold. Lab scenarios stay together. Weak lab attack
windows without corroborating behavior receive weight 0.375 instead of 0.5.
Grouped five-fold macro-F1 was 93.39% including the sparse views. Repeated
views and related lab scenarios limit what this estimates about a new site.

### First-pass comparison

The `cloud-9` features count provisioning attempts and flag pressure when at
least 60 requests fail and at least 75% of attempts fail in a quarter-hour.
The model also sees successful object listings followed by successful reads.
These contribute to the outbound path only in error-free windows with less
than 75% writes among object operations. The objects may differ. Neither
signal proves an attack. Older models retain their original inputs.

From the [public CloudTrail archive](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/),
153,314 events formed 9,418 previously unscored windows in member 08 and
members 18–19. We excluded duplicate IDs, prior events and principal windows,
and the outer quarter-hours of each segment. History restarts per segment.
Both models were frozen before scoring.

Only 1,933 windows have inferred labels. The same three identities and
campaign appear in earlier tests. Backup and Level6 approximate Discovery,
except for Level6 windows with at least 95% of requests from the documented
abuse source, which approximate attempted Impact. Root approximates BENIGN.
These assumptions are for evaluation only. The other 7,485 windows have
no reference labels and contribute no accuracy estimate.

| New windows with inferred labels | 1.9.0 | 1.10.0 |
|---|---:|---:|
| Attacks flagged | 1,134/1,921 | 1,140/1,921 |
| Correct family among attacks | 1,117/1,921 | 1,116/1,921 |
| Discovery recall | 1,117/1,912 | 1,107/1,912 |
| Attempted Impact recall | 0/9 | 9/9 |
| Owner windows flagged | 0/12 | 0/12 |
| Overall agreement | 58.41% | 58.35% |
| Agreement without recent history | 52.40% | 52.40% |

All 16 Discovery windows predicted as Impact contained sustained provisioning
failures (19,916 failed requests). Their reference labels were left unchanged.
Nine Impact windows come from one campaign. Neither Persistence nor
Exfiltration was measured here. See `public_comparison.json` for hashes,
confusion matrices and a separate replay of 1,033,174 previously scored events.

### Reviewed comparisons

| Development measure | 1.9.0 | 1.10.0 |
|---|---:|---:|
| Earlier scenario replay agreement, 803 windows | 84.06% | 84.68% |
| Paired attack recordings flagged | 45/75 | 46/75 |
| Paired attacks with expected family | 41/75 | 41/75 |
| Paired controls flagged | 9/75 | 9/75 |
| Other scenario controls flagged | 16/193 | 16/193 |
| Mixed benchmark attacks flagged | 7/14 | 7/14 |
| Mixed benchmark correct attack family | 6/14 | 6/14 |
| Mixed benchmark false alarms | 1/600 | 1/600 |

The mixed benchmark has 98.53% accuracy and 70.67% macro-F1. Recall was
599/600 BENIGN, 2/2 Discovery, 1/3 Exfiltration and 3/9 Impact. No window
had Persistence as its primary label. On a separate stress test outside
the mapped scenarios, the model flagged 24/260 attack recordings and 20/260
controls. The candidate fails release criteria. Keep it offline until
independently labeled captures show stronger family recall and fewer
false alarms.

### Reproduce the current fit

Use the prepared CSVs and an unused version. Omit `--archive` to retrieve
the pinned archive. The paired command includes disjoint control recordings
from 20 other scenarios. Use an unused version in place of `1.11.0` if
the model already exists. Metrics live under `models/cloud_entity/<version>/`.

```powershell
python -m app.lanes.cloud_entity.train --data "$d/train.csv" --holdout "$d/holdout.csv" --paired --archive "$d/aws_logs_redacted.zip" --inventory "$d/challenge.csv" --all-families --version 1.11.0
python -m app.lanes.cloud_entity.paired --archive "$d/aws_logs_redacted.zip" --version 1.11.0 --compare-version 1.10.0
python -m app.lanes.cloud_entity.release --training "$d/train.csv" --holdout "$d/holdout.csv" --version 1.11.0 --compare-version 1.10.0 --prior "$d/challenge.csv" --prior "$d/followup.csv" --prior "$d/independent.csv" --data "$d/flaws_context.csv" --replay
```

## Sparse inventory and matched AWS recordings

The 1.4.0 training path added 379 windows from 271 eligible numbered
attack/control pairs to 2,515 original windows. Each of the 16 lab scenarios
stays in a single cross-validation fold. Trials 0 and 5 are excluded across
logging configurations. A training pair sharing any timestamp with the
reserved trials is also excluded. The archive is SHA-256 pinned in
[recordings.py](recordings.py). These recordings were already reviewed in
the 1.3.0 experiment.

The lane counts successful resource, encryption, identity, schedule and
permission changes separately. For weak attack labels, a window must contain
a lifecycle operation and an action appearing in at least half the scenario's
attack runs and none of its controls. Control windows must contain lifecycle
or sensitive activity. Lab windows get weight 0.5 before class weighting.
Scenario names and the presence of an attack label never enter the model.

Version 1.5.0 adds two indicators for storage inventory and read-only
enumeration, bringing the total to 45 inputs. Training includes 941 Discovery
windows from the reviewed Splunk challenge, plus a view of the first real
request of each window without optional fields or prior history. Both views
have weight 0.05 and stay in the same principal fold. The 941 extra views
are excluded from compatibility statistics. The 4,776 training rows include
these views. Never use the challenge as an independent test of 1.5.0.

| Measured result | 1.2.0 | 1.5.0 |
|---|---:|---:|
| Mixed benchmark accuracy | 98.53% | 98.70% |
| Mixed benchmark macro-F1 | 67.28% | 72.36% |
| Mixed benchmark attacks detected | 7/14 | 7/14 |
| Mixed benchmark correct attack family | 5/14 | 6/14 |
| Mixed benchmark benign alerts | 0/600 | 0/600 |
| Reviewed AWS trials, attacks flagged | 60/75 | 45/75 |
| Reviewed AWS trials, controls flagged | 46/75 | 10/75 |
| Reviewed AWS trials, balanced accuracy | 59.33% | 73.33% |
| Two background captures, windows flagged | 34/442 | 17/442 |
| Separate unpaired runs, attacks flagged | 3/4 | 3/4 |
| Separate unpaired runs, expected family present | 1/4 | 3/4 |
| Separate unpaired runs, controls flagged | 1/3 | 0/3 |

The 1.5.0 mixed benchmark recall was 600/600 BENIGN, 2/2 Discovery,
1/3 Exfiltration and 3/9 Impact. Persistence had no examples. Five-fold
grouped macro-F1 was 77.60% including low-weight views in the fold scores.
The seven previously unscored runs contain 677 events. They came from
incomplete pairs, with overlapping times excluded across numbered, clean
and background recordings. A run counts as detected if any window alerts.
Related scenarios appear in training and redacted identities can recur.
The control and background results cannot predict production alert rates.

The reviewed 327-event CSV combines
[OTRF AWS logs](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/aws),
[Datadog recordings](https://github.com/DataDog/stratus-red-team/tree/2b63bed6d0d976b03e5124011ac9d53a9e6ecdf2/docs/detonation-logs)
and [Splunk](https://github.com/splunk/attack_data/tree/1ab5319331778dda9070637eb5221225dfec853b/datasets/attack_techniques).
The scenario mapping assigns honeybucket observations to Discovery and
selected S3 inventory and read activity from the transfer scenario to
Exfiltration. These are coarse scenario labels. The 1.4.0 model missed all
297 windows. The 1.5.0 replay matched 289/294 Discovery, 0/2 Exfiltration
and 0/1 Impact, giving 97.31% accuracy and 33.05% macro-F1. This set informed
feature design. It contains no benign windows. Routine inventory jobs can
look the same as reconnaissance.

From `backend`, use the prepared local CSVs. Skip training when the artifact
exists. Append `--archive <local-zip>` to the training or paired command to
reuse the pinned [AWS log archive](https://zenodo.org/records/19933893).

```powershell
$corpus = "data/datasets/cloud_entity"
python -m app.lanes.cloud_entity.train --data "$corpus/train.csv" --holdout "$corpus/holdout.csv" --paired --inventory "$corpus/challenge.csv" --version 1.5.0
python -m app.lanes.cloud_entity.paired --version 1.5.0 --compare-version 1.2.0
python -m app.lanes.cloud_entity.release --training "$corpus/train.csv" --holdout "$corpus/holdout.csv" --version 1.5.0 --compare-version 1.4.0 --prior "$corpus/challenge.csv" --prior "$corpus/followup.csv" --data "$corpus/independent.csv" --replay
```

Reports live in `outputs/evaluation/cloud_entity/1.5.0/`. For a new labeled
capture also exclude `independent.csv` with `--prior` and replace `--replay`
with `--check-release`. For ordinary uploads use the scoring command below
with the intended version.

## Input and behavior

Supply CSV, one event per JSONL line, or a JSON event, array or CloudTrail
`Records` envelope. Event history `Events` arrays with a nested or JSON-encoded
`CloudTrailEvent` are supported. Flat files require `timestamp`, `principal_name` and
`action`. Use account-qualified principals for multi-account files. The
[spec](spec.yaml) lists optional columns and aliases. An opaque event ID alone
does not describe an operation. Older placeholder files containing only
`event_id` must include the API action. Use ISO 8601 timestamps with offsets.
Naive timestamps are treated as UTC. Missing or malformed keys fail the file.
The [sample CSV](samples/valid_sample.csv) is synthetic and for smoke tests only.

The parser projects nested AWS identities onto an ARN or an account-qualified
fallback. The validator handles aliases. Each file is grouped by principal and
fixed UTC quarter hour, inclusive at the start and exclusive at the end.
Keep complete windows together when splitting exports. Each prediction covers
one window. The first service is metadata. Only a single unambiguous source
IP can corroborate another lane. Repeated nonempty event IDs fail validation.
The shared scorer also returns class probabilities, taxonomy and SHAP explanations.

The 53 numeric features include the original 35 volume, burst, identity and
operation measures. Ten additional features capture successful access changes,
bulk reads and mutations, transfer and disruption activity, enumeration denials
and breadth, peak second volume, operation diversity and mutation share.
Windows with 60 or more successful reads or mutations have a bulk flag.
A batch with at least 75% mutations is write-heavy. Ordinary backups can also
produce these signals. The model estimates a family from the whole window.
Raw identifiers, absolute times, scenario names and labels are excluded from X.
Only AWS-style actions were evaluated. Azure and GCP are unvalidated.

Version 1.2.0 adds eight features. They count current resource queries,
earlier resource queries, earlier events, denials, object reads and changes,
and summarize inventory sweeps and sensitive activity. Each principal gets
its own six-hour history in the current file. The lower boundary is included.
The current window and all later windows are excluded from history. Input
order does not matter. New files start with empty history. An inventory-only
window can contribute to a sweep signal if at least 12 resource queries
occurred across at least three earlier windows. Broad inventory queries and
repeated access denials can also contribute. A scheduled inventory task can
look similar, so review these predictions alongside normal business activity.

The history calculation searches sorted principal and time pairs, then
subtracts cumulative event counts at each interval boundary. A principal's
first window has zero history, including when another principal was active
at the same time. Input validation checks nested values in untyped columns
and skips Python callbacks on already typed strings.

## Run from the backend directory

Score an unlabeled file or print the labeled benchmark with the saved model.

```powershell
$corpus = "data/datasets/cloud_entity"
python scripts/score_file.py cloud_entity app/lanes/cloud_entity/samples/valid_sample.csv --version 1.2.0
python -m app.lanes.cloud_entity.train --evaluate --data "$corpus/holdout.csv" --version 1.2.0
python scripts/register_models.py cloud_entity 1.2.0 --check-only
python -m pytest -q tests app/lanes/cloud_entity/test_cloud_entity.py
```

On a clean checkout, prepare the public recordings and fit once. These commands
write ignored files under `data/datasets/cloud_entity` and `models/cloud_entity`.
The trainer refuses to overwrite an existing version. For new training data use
a separate labeled file for evaluation and specify a new version with `--version`.

```powershell
python -m app.lanes.cloud_entity.dataset
python -m app.lanes.cloud_entity.dataset --challenge
python -m app.lanes.cloud_entity.dataset --followup
python -m app.lanes.cloud_entity.train --data data/datasets/cloud_entity/train.csv --holdout data/datasets/cloud_entity/holdout.csv --version 1.2.0
```

Use the same trainer for an explicit full refit on verified labeled recordings.
Keep evaluation captures out of the training set. Upload predictions do not
feed back as ground truth. The artifact in `models/cloud_entity/1.2.0` holds
one five-class XGBoost booster, feature order, labels, training statistics,
metrics and a manifest. Earlier cloud feature sets remain compatible.

### Independent comparison

```powershell
$corpus = "data/datasets/cloud_entity"
python -m app.lanes.cloud_entity.release --training "$corpus/train.csv" --holdout "$corpus/holdout.csv" --data "$corpus/challenge.csv" --version 1.2.0 --replay
python -m app.lanes.cloud_entity.release --training "$corpus/train.csv" --holdout "$corpus/holdout.csv" --data "$corpus/followup.csv" --prior "$corpus/challenge.csv" --version 1.2.0 --check-release
```

Append `--compare-version 1.1.0` when the baseline is installed. The evaluator
requires event IDs, verifies training and benchmark SHA-256 digests against
the manifest, reproduces saved metrics, checks principal and event overlap,
and scores the external file. Results and confusion matrices are in
`outputs/evaluation/cloud_entity/1.2.0/external.json`. Use `--replay` on reviewed
captures to write `replay.json` separately. Use `--prior` for each reviewed
file whose event IDs and principals must be excluded from a new test.
The optional `--check-release` exits nonzero unless **both** captures meet
the same targets used for SIEM (92% accuracy, 90% recall for each attack
family and at most 1% benign false alarms). Missing classes fail this check.
This lane-local check is separate from the shared registration command.
`--check-only` verifies artifact compatibility and cannot establish accuracy.

## Evidence and limits

| Evaluation | 1.1.0 | 1.2.0 |
|---|---:|---:|
| Principal-grouped cross-validation macro-F1 | 75.94% | 81.65% |
| Cross-validation attack recall | 72/83 | 75/83 |
| Cross-validation false alarms | 2/2,432 | 6/2,432 |
| Mixed benchmark, attacks detected | 7/14 | 7/14 |
| Mixed benchmark, correct attack family | 5/14 | 5/14 |
| Mixed benchmark, false alarms | 0/600 | 0/600 |
| Reviewed Splunk replay, correct family | 4/949 | 933/949 |
| New Splunk scenarios, detected | 1/6 | 1/6 |
| New Splunk scenarios, correct family | 0/6 | 1/6 |

The mixed benchmark and 949-window replay influenced feature selection.
The replay is dominated by Discovery and has no benign controls. Its 98.31%
family score cannot estimate unseen accuracy. Of the replay windows, 927/935
with recent activity and 6/14 without it were classified correctly. The
corresponding family counts for 1.1.0 were 0/935 and 4/14. The two groups
have different traffic mixes. On the mixed benchmark both models detected
one of three attacks without recent activity and six of eleven with it.

The follow-up originally used four other
[Splunk scenarios](https://github.com/splunk/attack_data/tree/b9dd4333b240f17a61eebbb5dc0c1ff3c66f2237/datasets/attack_techniques)
with ten events, five new principals, and no shared event IDs. The scenario
mapping assigns four windows to Discovery (1 correct) and two to Persistence
(0 correct). The sample is too small to assess generalization. Neither
scenario set has reviewed ground truth for each individual window.

## Compact classifier experiment and paired evaluation

The 1.3.0 fit used the same 22,075 training events as 1.2.0. It uses 28 inputs
including account changes without associated cleanup, destructive activity,
focused inventory and sensitive operations. Four new behavior columns are
available alongside the original 53 for compatibility. For a clean checkout,
the following optional commands reproduce the experiment from `backend`.
Skip the fit when the artifact already exists.

```powershell
$corpus = "data/datasets/cloud_entity"
python -m app.lanes.cloud_entity.train --compact --version 1.3.0 --data "$corpus/train.csv" --holdout "$corpus/holdout.csv"
python -m app.lanes.cloud_entity.paired --version 1.3.0 --compare-version 1.2.0
```

The second command reads the [redacted AWS logs published by Dhooghe et al.](https://zenodo.org/records/19933893)
in memory. To use an existing copy, append `--archive <path-to-aws_logs_redacted.zip>`.
The evaluator verifies the archive SHA-256, reads only the numbered
CloudTrail recordings and maps scenario families according to Table I of
the [study](https://chungkim.io/doc/dsn26-telemetry.pdf). Each pair matches
scenario, logging configuration, web application variant and trial number.
The evaluator interprets `y` as the attack run and `n` as the control. It skips
12 incomplete or empty pairs. Setup and cleanup can themselves generate
suspicious operations in both runs. The controls represent laboratory
workflows, so these false alarm rates do not estimate production rates.

Eight scenarios (181 pairs) informed development. The final comparison
reserved eight other scenarios (166 pairs) covering Impact, Persistence
and Exfiltration. Splits share no event timestamps. Identifier redaction
prevents reliable identity and event ID matching. Each recording has
isolated history. One or more non-benign window predictions flags a run.
Balanced accuracy averages attack recall and control specificity.

| Evaluation | 1.2.0 | 1.3.0 |
|---|---:|---:|
| Grouped cross-validation macro-F1 | 81.65% | 82.21% |
| Grouped cross-validation attack recall | 75/83 | 73/83 |
| Grouped cross-validation false alarms | 6/2,432 | 1/2,432 |
| Mixed benchmark, correct family on attacks | 5/14 | 6/14 |
| Mixed benchmark, attacks flagged | 7/14 | 7/14 |
| Development pairs, balanced accuracy | 56.91% | 69.06% |
| Reserved pairs, attack recordings flagged | 116/166 | 33/166 |
| Reserved pairs, control recordings flagged | 89/166 | 33/166 |
| Reserved pairs, balanced accuracy | 58.13% | 50.00% |

The compact model also matched 3/6 family labels in the earlier follow-up.
Both prior Splunk sets were reviewed before this fit. Use
`outputs/evaluation/cloud_entity/1.3.0/paired.json` for per-scenario results
and model hashes. The paired test is diagnostic and cannot certify a release.

The [Ariel Cyber Innovation Center Cloud Log Sampling Dataset, 2026](https://github.com/ArielCyber/cloud_log_sampling)
contains AWS recordings from controlled scenarios and simulated user traffic.
Training uses both TrainOn archives plus selected [Datadog recordings](https://github.com/DataDog/stratus-red-team/tree/main/docs/detonation-logs)
and [Splunk attack samples](https://github.com/splunk/attack_data).
Supplemental labels are inferred from the recording and selected operations.
The [dataset builder](dataset.py) pins source revisions and documents scenario
mappings. It removes duplicate event IDs and excludes overlapping train windows.
The Ariel TestOn archive supplies the entire benchmark. No event IDs or
principal-window pairs overlap. Principals may recur at different times.

Every training and evaluation event requires a recognized label. Within a
window the most frequent attack family wins, with alphabetical ties. Benign
events only determine the label when no attack is present. Five benchmark
windows contain multiple attack families. The only persistence activity shares
a window with a more frequent family. Persistence recall is unmeasured there.

One histogram XGBoost classifier uses inverse square-root class weights and
four-fold principal-grouped validation for round selection. During training
only, the seven windows mixing background and attack events get an additional
weight equal to their attack event fraction. All evaluation windows count
equally. Grouped out-of-fold macro-F1 was 81.65% with 90.36% attack recall.
The table shows the separate
benchmark, also used to compare feature variants. It is no longer a blind test.

| Family | Train windows | Benchmark windows | Correct | Recall |
|---|---:|---:|---:|---:|
| BENIGN | 2,432 | 600 | 600 | 100% |
| Discovery | 8 | 2 | 2 | 100% |
| Exfiltration | 17 | 3 | 1 | 33.33% |
| Impact | 4 | 9 | 2 | 22.22% |
| Persistence | 54 | 0 | — | Unmeasured |

Training used 22,075 events and evaluation used 24,079 after deduplication.
Of 614 benchmark windows, 605 were correct (98.53%). Predicting only benign
would already score 97.72%. Macro-F1 remained 67.28% across the
four represented classes. See `models/cloud_entity/1.2.0/metrics.json` for the
confusion matrix and per-class metrics, and `manifest.json` for input hashes.
Training and offline scoring leave the database and active models unchanged.

### Historical Splunk scenario evaluation through 1.1.0

Nine additional [Splunk recordings](https://github.com/splunk/attack_data/tree/b9dd4333b240f17a61eebbb5dc0c1ff3c66f2237/datasets/attack_techniques)
produced 4,871 unique events. Excluding principals seen in either prior
split and identities associated with reused event IDs left 3,929 events
from 10 principals. The following results were measured after model selection.

| Scenario label | Windows | 1.0.0 correct | 1.1.0 correct |
|---|---:|---:|---:|
| Discovery | 941 | 1 | 1 |
| Exfiltration | 4 | 0 | 0 |
| Impact | 1 | 1 | 1 |
| Persistence | 3 | 1 | 2 |
| Total | 949 | 3 | 4 |

The model flagged 4/949 windows (0.42%). All four flags matched the assigned
family. Macro-F1 was 45.05% over four families. These are scenario-derived
labels without benign controls. Of 941 Discovery windows, 940 contained
one to four events of a single type. Repeated activity across days may
appear routine within an isolated quarter hour. Window-level intent is
unverified. Collect independently reviewed attack and benign windows,
including ordinary inventory and backup jobs, before reassessing release.
