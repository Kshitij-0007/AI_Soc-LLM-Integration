# AI-SOC | Dashboard design brief

## Paste into Figma Make

Design a high-fidelity, clickable desktop application for **AI-SOC**, a security operations platform that analyzes uploaded network flows, Windows host events and AWS CloudTrail activity. The main user is an analyst deciding which incident to investigate first, what evidence supports it and whether any files failed. A second user is a security lead reviewing the reliability of the deployed models.

Start on a populated **Run overview** for one completed analysis. Make the largest area a ranked incident queue. Show the affected entity, severity, score, source and MITRE ATT&CK tactic before the analyst clicks. A slim left sidebar holds Overview, New analysis, Incidents, Predictions, Models and Reports. Put a short run ID with a copy action, UTC time range, last refresh, service health and a prominent **Analyze files** button in the header. Keep the selected run visible across pages. Use the full UUID behind the short display ID.

Use a calm midnight-blue interface with high-contrast text, teal primary actions, restrained borders and crisp typography. Give each log source a consistent accent and icon. Reserve red and amber for severity or failure. Use a compact severity distribution, readable horizontal bars and a time-based activity chart. Avoid decorative maps, flashing alerts, giant gauges, glowing gradients and fabricated live feeds. Make the application feel like an analyst's working desk.

Build a linked prototype from upload to file validation, processing, overview, incident details and individual predictions. Let an analyst move from a suspicious entity to its predicted family, confidence and alternative classes without losing filters. Include empty, loading, partial success, invalid file, unavailable service and zero-incident states. Show Reports as unavailable in the current product. Provide a separately labeled future report preview. Use fictional sample values with a persistent **Illustrative data** label on populated design frames. Follow the detailed requirements below.

## What the product does

1. The analyst adds one or more log files and explicitly chooses a log type for each. Keep the file order and selection paired throughout submission.
2. Each source has a separate worker pool and its own XGBoost classifier. Files can progress independently. A bad file can fail while other jobs finish.
3. The backend normalizes names, validates required fields, handles missing optional values and rejects unusable rows. It builds numeric behavior features for each flow or time window.
4. Each prediction contains a native class, confidence, probabilities for alternatives, a shared classification and a MITRE tactic. PostgreSQL stores the run, jobs, scored events, predictions and incident records.
5. The current correlator groups repeated non-benign predictions by entity and shared classification. A single flag can appear in Predictions without creating an incident. Display the severity and score returned by the server.
6. A planned reporting stage summarizes incidents and proposes actions. Model outputs and incident scoring stay separate from the explanations.

### Log sources and model coverage

| Source | Accepted files | Unit and entity | Non-benign classes |
|---|---|---|---|
| NetFlow | CSV, JSONL | One flow, source IP | PortScan, Brute Force, DoS, DDoS, Web Attack, Bot |
| SIEM / EDR | CSV, JSONL | Host over 5 minutes | Lateral Movement, Persistence, Credential Access, Defense Evasion |
| Cloud Entity | CSV, JSONL, JSON | Principal over 15 minutes | Discovery, Persistence, Exfiltration, Impact |

All three models can return BENIGN. There are 14 source-specific attack labels and 13 distinct label names because Persistence appears twice. Preserve the source with the label. These are broad families, not a count of unique exploits.

## Layout and visual system

- **Desktop** — 1440 × 1024 reference frame, 216 px fixed sidebar, 72 px top bar, 32 px main margins, 12 columns, 20 px gutters. Keep the top incident rows above the fold at 1440 × 900. Include a wide 1920 px analyst view.
- **Tablet and phone** — At 1024 px use a 72 px navigation rail and two KPI columns. At 390 px use a menu, stacked source summaries, cards instead of wide rows and a full-screen detail sheet. Keep entity, severity and primary action visible. Do not hide failed jobs.
- **Type** — Inter or a similar sans serif. Page heading 28/36 semibold, card title 16/24 semibold, table text 14/20, captions 12/18, KPI figures 30/36 with tabular figures. Use IBM Plex Mono for addresses, identifiers and timestamps.
- **Palette** — Canvas #08111F, navigation #0B1525, surface #101E31, raised surface #17283E, stroke #2A405A, primary text #F1F5FB, muted text #A6B9CF. Primary action #5DE4CB with dark text. NetFlow #69B8FF, SIEM #B5A2FF, Cloud #5DE4CB. Critical #FF7B86, High #FFAC68, Medium #F4D267, Low #91C5FF. Use a label and icon with color.
- **Components** — 8 px spacing grid, 12 px card radii, 8 px input radii, 44 px buttons, 48–52 px table rows, 1 px borders. Use restrained 150–200 ms transitions, visible keyboard focus and a reduced-motion variant. Support 4.5:1 text contrast. Every chart needs accessible values and a table alternative.

## Screens and interactions

### 01 · Run overview

**Header** — Show run status, short ID, UTC coverage, last refreshed time, health and Analyze files. Label the time range “Log timestamps” to distinguish it from upload time. Show “Coverage unavailable” if timestamps are missing. A completed run stays static until the user refreshes it.

**Four KPI cards** — Valid input rows, rejected input rows, incidents and affected entities. Sum rows from job records. Count incidents by incident ID and affected entities by distinct incident entity. A small caption under each value explains the denominator. Click rejected rows to open the validation summary. Click incidents to focus the queue.

**Incident queue** — Use the left eight columns for the queue and the right four for severity and source summaries. Default sort by descending score. Use a segmented severity filter, source chips, entity search and a clear-all action. Keep the table header sticky. Columns are severity, entity, MITRE tactic, source badges, score and an open arrow. Group identical tactic labels for display. Treat score as a number out of 100 when converting from 0–1, without a percent sign.

**Severity distribution** — Four horizontal bars with count and severity label, including zero categories. The total must match the current incident filter. Selecting a bar filters the queue. Score bands are Critical ≥80, High 60–79, Medium 40–59 and Low below 40. Use the backend severity if the rounded number is near a boundary.

**Source summaries** — Three compact rows with source icon, file completion and valid/rejected counts. Click to inspect that source. Show “No file supplied” when absent. A lane being enabled is different from its having an active model.

**Activity over time** — Plot time-bucketed flagged predictions with UTC labels, separate series per source and hover counts. Label it “Loaded predictions” when the response is limited. Use separate source requests to identify the source. Do not sum the series and call them attacks. A flow and a 15-minute principal window represent different units. Provide a coverage banner when any query reaches its limit.

### 02 · New analysis

Use a drop zone and Browse files. Render a row for each file with filename, size, required log-type dropdown, accepted formats, remove action and inline errors. Disable submission until every file has a valid choice. Read enabled sources and formats from the API. Do not guess the source. Explain the upload limit from configuration. Offer a “Required fields” panel with canonical field names.

| Source | Required fields after normalization | Useful optional context |
|---|---|---|
| NetFlow | timestamp, src_ip, dst_ip, dst_port, flow_duration_ms | Protocol, bytes, packet counts, TCP flags |
| SIEM / EDR | timestamp, host_name, event_id | User, source IP, channel, audit context |
| Cloud Entity | timestamp, principal_name, action | Service, region, identity type, error code, source IP, event ID |

Show an example validation message such as “Missing host_name. Check Computer, ComputerName, host.name or winlog.computer_name.” Make it easy to correct the source and start a new run. Preserve successful file results.

### 03 · Processing and data quality

Show one job per file with Queued, Running, Done or Failed. Poll every two seconds while work remains. Display “2 of 3 files finished” using terminal job counts. Use indeterminate progress inside running jobs unless a real percentage exists. Expand rows to show total, valid, rejected, missing columns, renamed fields, defaulted optional fields and error messages. Preserve successfully scored files when another fails. If all fail, show a correction path. If polling fails, show the last known state and Retry. Never count a network error as a failed analysis.

### 04 · Incident investigation

Open a 480 px right drawer or full detail page. Keep the table selection and scroll position. Show severity, score, entity, incident ID, creation time when available, tactics, contributing sources and flags. Provide “Copy entity” and “Find related predictions.” Label entity matches as related results. Exact evidence links and a full event timeline need additional API support. Avoid automated containment buttons.

### 05 · Predictions explorer

Use source tabs and a confidence threshold with Apply and Reset. Show entity, event or window time, native class, confidence bar, shared classification and tactic. Add a local “Show benign” toggle and search that clearly apply to loaded rows. A detail drawer shows probabilities in descending order, with the top class and runner-up highlighted. A confidence tooltip should read “The model’s probability for this class. Verification requires labeled data.” Preserve the source and filters when navigating back. Hide raw payloads, internal file paths and secrets.

### 06 · Model performance

One card per source with active version, evaluation dataset, evaluation type, available support, accuracy, macro-F1 and date if provided. Click through to a labeled confusion matrix with actual classes on rows and predictions on columns. Include counts and row percentages, per-class precision, recall, F1 and support. Show “No examples” for a class with zero support. Show unavailable values as a dash. Use separate sections for attack detection and correct family classification. Never average the three models' accuracy.

Explain each metric in a tooltip. Accuracy is the share of all correct predictions. Precision is how many predictions for a class were correct. Recall is how many actual examples of that class were found. F1 combines precision and recall. Macro-F1 weights supported classes equally. Support is the number of labeled examples. False-positive rate is the share of benign examples flagged. Keep training, validation, reviewed replay and independent evaluation visually distinct. Never show an offline candidate as deployed.

### 07 · Reports

Current version — Display “Report generation isn’t configured for this installation” with a return action. Keep the download button disabled.

Future preview — Create a separate design frame with an executive summary, analyzed files, data quality, affected entities, severity, incident explanations, immediate actions, short-term fixes and long-term prevention. Include pending, generating, ready, failed and fallback-template states. Display a PDF action only after generation succeeds. Label generated recommendations as requiring analyst review.

## Prototype content

Use these illustrative figures consistently. They describe a fictional run, separate from model evaluation.

| File | Source | Received | Valid | Rejected |
|---|---|---:|---:|---:|
| edge-flows.csv | NetFlow | 76,000 | 75,950 | 50 |
| windows-security.jsonl | SIEM / EDR | 34,000 | 33,980 | 20 |
| cloudtrail.json | Cloud Entity | 18,000 | 17,970 | 30 |
| **Total** | **3 files** | **128,000** | **127,900** | **100** |

Display 18 incidents across 12 affected entities. Use 0 Critical, 0 High, 11 Medium and 7 Low in the primary example. Include an alternate severity stress frame for the full four-band design. Example rows include 192.0.2.24 with Reconnaissance, FIN-WS-07 with Credential Access and audit-reader with Discovery. A sample NetFlow detail can show PortScan 86%, BENIGN 8%, Brute Force 3%, DoS 2% and Bot 1%, with the remaining classes at 0%. An incident score of 43/100 is a separate field.

## Required states and copy

| State | Suggested copy | Action |
|---|---|---|
| Empty | Analyze your first set of logs. | Add files |
| Source unavailable | No active model is available for this log type. | Review models |
| Partial success | Two files finished. One file needs attention. | View failed file |
| No incidents | No predictions met the incident grouping criteria. | Review predictions |
| Truncated results | Showing the first 10,000 matching predictions for this source. | Narrow filters |
| Connection lost | Updates paused. Showing the last received results. | Retry |
| No labels | Accuracy requires verified outcomes. | View probabilities |
| No matching data | No results match these filters. | Reset filters |

## Developer handoff

| UI area | Existing API or constraint |
|---|---|
| Service health | GET /api/health returns database status and lane count. Avoid claiming every worker is healthy. |
| Source options | GET /api/lanes returns formats and enablement. |
| Active model | GET /api/models returns active versions and stored metrics keyed by source. |
| Submit | POST /api/runs with ordered files[] and lanes[] fields, returning a run ID and jobs. |
| Status | GET /api/runs/{run_id} includes job counts, validation and errors. |
| Predictions | GET /api/runs/{run_id}/results accepts lane, min_conf and limit. Default 100, maximum 10,000 rows. The row omits the lane, so request by source. |
| Incidents | GET /api/runs/{run_id}/incidents returns incident summaries. |
| Reports | The currently registered report handlers return HTTP 503. The download route is not registered. |

Keep a screen for opening a known run ID. A server-wide run history, true live streaming, long-term trends, full result pagination, analyst assignments, remediation actions, retraining controls and system-wide reporting need additional backend work. Keep these in a clearly marked future page.

## Figma delivery checklist

Create pages for Foundations, Components, Desktop, Responsive, Prototype and Future features. Use Auto Layout, color and typography variables, named components and interactive variants for states. Connect two journeys. The first goes from files to results to an incident and a prediction. The second shows an incorrect log type, a partial result, corrected upload and a new analysis. Include keyboard focus, loading skeletons, empty values, long filenames, no results and a failed service. Hand off view widths, component spacing, format rules, chart denominators and API dependencies with the frames.
