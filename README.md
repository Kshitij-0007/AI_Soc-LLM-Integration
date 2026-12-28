# AI-SOC

## Website

The Vite React client in `frontend/` uses JavaScript and JSX. It sends REST
requests to the Spring Boot Maven service in `backend/website/`. Spring calls
the Python FastAPI analysis service in `backend/`. Only FastAPI loads models
and accesses the analysis database.

This setup is for local use. Login, signup, bearer tokens and per-user
authorization are pending. Keep the services on loopback. History shows
submissions in the current tab until reload. The analysis database retains
the original runs. Reports, AI recommendations and analyst feedback have
unavailable states in the UI.

Use JDK 21 or 25 with `JAVA_HOME` set, Node.js 24 with npm and a configured
Python installation. Start each service in a separate terminal from the
repository root. For a new Python installation, complete the setup below first.

**1. Start FastAPI** on port 8000.

```powershell
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

**2. Start the website API** on port 8081. The wrapper downloads Maven on
first use. Use `sh mvnw` in place of `.\mvnw.cmd` on Linux.

```powershell
cd backend/website
.\mvnw.cmd spring-boot:run
```

**3. Start React** and open [the dashboard](http://127.0.0.1:5173).

```powershell
cd frontend
npm ci
npm run dev
```

Check [service health](http://127.0.0.1:5173/api/health) through the
entire chain. Choose **New Analysis**, add a file and select the matching
model. The dropdown only offers enabled lanes with registered models.
Results display up to 10,000 predictions per lane and identify capped views.

Spring reads `FASTAPI_URL`, `WEBSITE_HOST`, `WEBSITE_PORT`, `MAX_UPLOAD_MB`
and `WEBSITE_REQUEST_MB` from its environment. The upload defaults are
200 MiB per file and 610 MiB per request. Align the per-file setting with
FastAPI. If you move Spring, set `WEBSITE_API_URL` in
`frontend/.env.local` and restart Vite. Vite proxies `/api` in development
and preview. A static deployment needs the same route to Spring.

Run `.\mvnw.cmd verify` in `backend/website` and `npm test` followed by
`npm run build` in `frontend`. Automated tests do not require a database.

## Python analysis service

The Windows SIEM/EDR lane scores five-minute host windows. Its
[lane guide](backend/app/lanes/siem_edr/README.md) covers input fields,
training, measured performance, and offline scoring.

The local API accepts NetFlow CSV and JSONL uploads and writes jobs, events and predictions to PostgreSQL. The Python service, its tests and training tools live in `backend/`. Use Python 3.11 or later. From the repository root, start with

```powershell
cd backend
```

Run the following commands from that directory.

1. Install the dependencies with `python -m pip install -r requirements.txt`.
2. On a new checkout, copy `.env.example` to `.env` and enter the connection URL for your PostgreSQL database. Set `ENABLED_LANES=["netflow"]` for NetFlow only.
3. Run `python scripts/init_db.py` to create the tables and apply pending migrations in the configured database.
4. On a fresh database, train the baseline using the [NetFlow public 100k recipe](backend/app/lanes/netflow/README.md#files-and-reproduction). Register that baseline once. On an installation with an active model, start the API directly. Initial registration establishes a comparator. Field accuracy requires independent measurement.

```powershell
python scripts/register_models.py netflow public-100k-v1 --activate
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

With the server running, execute `python scripts/smoke_test.py` in another terminal. It uploads 300 bundled flows, polls the run, checks the result count and prints the run ID. Each invocation creates one run and retains the upload and its predictions.

Open `http://127.0.0.1:8000/docs` for the upload form. The multipart fields are `files[]` and `lanes[]`, with one lane per file in matching order. `GET /api/health` checks database connectivity and `GET /api/models` lists the active model. LLM and PDF reporting are outside this local setup.

The [NetFlow release assessment](docs/netflow-release-2026-12-06.pdf) records
the latest independent first-pass measurements, release decision and database relationships.

## Learning from reviewed NetFlow traffic

The running API checks `data/reviewed/netflow/` every five minutes. Give write
access to reviewers only. Submit representative CSV captures with verified
native family labels, including BENIGN. Write to a temporary name and rename
the complete file to `.csv`. Ordinary upload clients continue to score files
through the existing API. Their predictions supply no ground truth. Results on
a corrections-only or attack-enriched sample describe that sample's mix.

Apply migrations with `python scripts/init_db.py`. For a new installation,
download the public replay inputs using the 100k recipe in the
[lane guide](backend/app/lanes/netflow/README.md), then run
`python scripts/fetch_learning_checks.py` for the pinned independent files.
Install and verify the IoT-23 pack with `python scripts/fetch_iot23_netflow.py` before enabling retraining. Start the API to run the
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
3. The service measures family accuracy on all newly reviewed flows for the
   active version. Once there are 100 reviews, accuracy below 90% triggers a
   replacement fit. It also triggers when attack recall falls below 90% on at
   least 100 reviewed attacks, or the false-positive rate exceeds 1% on at least
   100 reviewed benign flows. Older batches contribute to family accuracy only.
   The thresholds and sample sizes can be configured in `.env`.
4. The fit combines baseline captures, labeled publisher captures and up to
   50,000 recent reviewed patterns. The baseline sampler shares its row budget
   across families. Each publisher capture contributes distinct feature vectors
   per family, with up to 16,000 per family per capture. A repeated publisher
   vector receives weight proportional to the square root of its frequency.
   A stable fingerprint split reserves about a fifth of reviewed patterns for validation. Verified errors from reviews and
   newly sampled publisher rows receive double weight. Augmented copies inherit
   their source row's weight. Training excludes feature matches with the
   reserved review and regression sets supplied to the fit.
5. The two versions score the same release captures. Promotion requires at
   least 92% accuracy per capture, 90% attack recall overall and for each
   supported attack family present, and at most 1% false positives. It also
   checks for deterioration relative to the active model. Binary capture
   accuracy measures attack versus benign. Family-labeled capture accuracy
   requires the correct family. PostgreSQL records the automatic decision and
   scores. A transaction switches the single active version only after a pass.
   Automatic candidates that fail are discarded.

The watcher runs during the API lifespan and resumes pending reviews on
startup. The PostgreSQL advisory lock serializes reviews and releases. Each
batch is measured against the model that originally scored it. Newly trained
versions change future predictions. The service keeps earlier predictions
linked to the original version.

## Train, evaluate and release NetFlow

Version 3 adds the number of sources contacting a destination and the time
since the previous flow between the same endpoints within a closed minute.
Version 4 also measures how many distinct peers received unanswered flows on
the same port, their share among observed peers, and the inbound flow count
for that port at the destination. Older artifacts select their original columns.
The model estimates the attack probability by summing the attack-family
probabilities. A threshold selected on development captures determines whether
to alert. Calibration evaluates observed probability boundaries. Small benign
cohorts contribute to the pooled false-positive budget. A capture also has its
own calibration budget when it has enough benign rows to measure that rate.
Every release capture is still checked separately. The highest-probability attack family supplies the label for an alert.
Version 2 artifacts retain their original decision rule.

Use a new version name for each fit. The command below uses a CUDA-capable
XGBoost installation. Use `--device cpu` for CPU training.

```powershell
python scripts/init_db.py
python scripts/fetch_iot23_netflow.py
python scripts/fetch_learning_checks.py
python scripts/train_netflow_first_pass.py --version netflow-next --device cuda --promote-if-qualified
```

The command trains one XGBoost model, compares it with the current active
version and returns a failure status if it cannot release it. A failed
production release keeps its evaluation and discards its staged booster. Omitting
`--promote-if-qualified` saves the candidate and evaluation for inspection.
Manual activation and automatic replacements both check the active version
under the same database lock. To inspect a replacement without writing to the
registry, run `python scripts/register_models.py netflow netflow-next --check-release`.

The trainer verifies source checksums and rejects a repeated timestamped flow
identity across IoT-23 captures. Training and development require explicit row
labels. It excludes H7, an unlabeled sample whose 16,000 flows match M7. The
publisher designates H7b as benign at the capture level. Installed historical
CTU-13 and M34 regression captures join the pinned replay, independent UNSW and
IoT-23 evaluation. M3, M17 and the independent CIC UDP and Monday follow-ups
are reserved for subsequent releases. Fetch the CIC inputs with
`python scripts/fetch_learning_checks.py`.
A missing required pack stops release evaluation.

- `models/netflow_model/<version>/metrics.json` holds the model metrics.
- `outputs/evaluation/<version>/results.json` records per-capture confusion
  counts, family predictions, input provenance, model checksums and failed criteria.
- `GET /api/models` returns the serving version and its registered metrics.
- `python scripts/review_netflow.py --status` reads the latest automatic review
  decision from PostgreSQL.

Repeated evaluations on the same captures measure regressions. Estimate
first-pass accuracy on a new capture after freezing the model and threshold.
Publisher data and capture descriptions are available in the
[CTU IoT-23 archive](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/).

## Uploaded datasets

Each API run stores original files in the repository-level `data/uploads/<run_id>/raw/` and creates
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
