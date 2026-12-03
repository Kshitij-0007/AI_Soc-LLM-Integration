# AI-SOC local NetFlow setup

The local API accepts NetFlow CSV and JSONL uploads and writes jobs, events and predictions to PostgreSQL. Run these commands from the project root with Python 3.11 or later.

1. Install the dependencies with `python -m pip install -r requirements.txt`.
2. On a new checkout, copy `.env.example` to `.env` and enter the connection URL for your PostgreSQL database. Set `ENABLED_LANES=["netflow"]` for NetFlow only.
3. Run `python scripts/init_db.py` to create the tables and apply pending migrations in the configured database.
4. Use the single trained NetFlow model. On a fresh checkout, first follow the [NetFlow training instructions](app/lanes/netflow/README.md#reproduce-the-fit) to create the git-ignored artifacts. Register the model and start the API.

```powershell
python scripts/register_models.py netflow public-10k-v1 --activate
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

With the server running, execute `python scripts/smoke_test.py` in another terminal. It uploads 300 bundled flows, polls the run, checks the result count and prints the run ID. Each invocation creates one run and retains the upload and its predictions.

Open `http://127.0.0.1:8000/docs` for the upload form. The multipart fields are `files[]` and `lanes[]`, with one lane per file in matching order. `GET /api/health` checks database connectivity and `GET /api/models` lists the active model. LLM and PDF reporting are outside this local setup.

## Learning from reviewed NetFlow traffic

The running API checks `data/reviewed/netflow/` every five minutes. Give write
access to reviewers only. Submit representative CSV captures with verified
native family labels, including BENIGN. Write to a temporary name and rename
the complete file to `.csv`. Ordinary upload clients continue to score files
through the existing API. Their predictions supply no ground truth. Results on
a corrections-only or attack-enriched sample describe that sample's mix.

Apply migrations with `python scripts/init_db.py`. For a new installation,
download the public replay inputs using the 100k recipe in the
[lane guide](app/lanes/netflow/README.md), then run
`python scripts/fetch_learning_checks.py` for the pinned independent files.
The current workspace already has these inputs. Start the API to run the
watcher. For immediate ingestion or a status check, use:

```powershell
python scripts/review_netflow.py reviewed.csv --source "SOC review, capture 42"
python scripts/review_netflow.py --status
```

1. Score the reviewed flow features with the current active model and compare
   the predicted family against the supplied outcome. PostgreSQL stores batch
   provenance, model ID, row counts and the decision in `netflow_review_batches`.
   The file digest makes repeat submissions idempotent.
2. Store distinct numeric feature vectors and their labels in
   `netflow_pattern_memory`. Repeated patterns increment observation counts.
   The latest unambiguous reviewed label wins. Conflicting labels for one
   vector within a file are skipped for training. The table stores features
   under the version of the feature extractor that generated them.
3. When at least `NETFLOW_MIN_REVIEW_ROWS` (default 100) newly reviewed flows
   for the active model accumulate, compare their family accuracy with
   `NETFLOW_RETRAIN_ACCURACY` (default 0.90; set to 0.85 for an 85% trigger).
   A drop below the threshold fits a new XGBoost ensemble using a reproducible
   sample of baseline captures and up to 50,000 recent reviewed patterns.
   Verified training patterns the active model misclassifies receive twice the
   replay weight of correctly classified patterns in the same class.
   A stable fingerprint split reserves about one fifth of those patterns
   for validation. Training excludes feature matches against evaluation data,
   including matches introduced by missing-feature augmentation.
4. Evaluate both versions on the same captures. Automatic promotion requires
   at least `NETFLOW_RELEASE_ACCURACY` (default 0.92) on each set and no decrease
   in accuracy, supported-class macro-F1 or attack recall, or increase in benign
   false positives. The UNSW check measures binary attack detection. Other
   checks measure native family classification on mapped labels. Store the scores
   and failed criteria in PostgreSQL. Rejected candidate files are temporary.
   Passing candidates switch through a registry transaction after an incumbent
   check. In-flight scoring may complete using the previously selected model.

   When the CTU-13 capture pack is installed in
   `data/raw/netflow/real/ctu-dec03/`, its three pinned evaluation CSVs also
   participate in future promotion decisions. The review importer blocks their
   file digests. Individual experimental runs and capture manifests record which
   captures were sealed for each round.

The watcher runs during the API lifespan and resumes pending reviews when it
starts. PostgreSQL serializes training across workers. The CLI can process
pending batches without the API. Repeated benchmark use makes those captures
regression tests; reserve fresh, representative labeled sensor traffic to assess
real deployment accuracy.

## Uploaded datasets

Each API run stores original files in `data/uploads/<run_id>/raw/` and creates
`train/` and `test/` directories for later preparation. Scoring accepts unlabeled files.

Prepare a labeled binary demo dataset with the existing separation script:

```powershell
python -m app.lanes.netflow.prepare_data --data data/raw/netflow/netflow.csv --output-dir data/datasets/netflow --sections
```

Each invocation creates `data/datasets/netflow/<dataset_id>/raw/`, `train/train.csv`
and `test/test.csv`. The raw copy preserves the input bytes. The split is the
existing stratified 80/20 split for the binary demo. Real capture evaluation
uses the temporal or separate-capture workflow in the NetFlow lane README.

## Live NetFlow input and acceptance criteria

An exporter or collector can pipe canonical JSON lines into the local scorer:

```powershell
Get-Content capture.jsonl | python -m app.lanes.netflow.live --model-dir models/netflow_model/public-10k-v1
```

Each line represents a completed flow. Supply an ISO timestamp (UTC recommended),
source and destination IP, destination port and duration in milliseconds, plus
the directional counters and flags available from the exporter. Feed one sensor
per process in event-minute order. Predictions are emitted on standard output
when the next minute arrives or the input closes. An idle open pipe retains its
last window. A late record from a closed minute, an invalid required value or an
oversized window stops the scorer. The caller is responsible for buffering,
replay and storing outputs. This entry point scores locally without PostgreSQL.

The release target is at least 92% accuracy on each labeled capture using its
documented family or binary task. Record attack recall, benign false positives,
per-family support, and input rejection rates alongside accuracy. Reserve
untouched captures for the final check. A deployment decision also requires
collector-specific tests for delayed flow exports, idle periods, restart and
replay, sustained peak flows per second, and end-to-end alert delay.
