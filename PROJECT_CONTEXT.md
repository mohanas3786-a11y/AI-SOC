# AI-SOC Analyst Project Context

This file is an agent handoff for the `ai-soc-analyst` workspace. It explains what the project is, how the current scripts fit together, what artifacts already exist, and where the new FastAPI microservice should connect.

## 1. Project Purpose

This repository is a network intrusion detection and automated response prototype built around the NSL-KDD dataset.

It currently has two major tracks:

1. A local Python analytics pipeline for:
   - training supervised and hybrid detection models,
   - explaining alerts,
   - generating incident tickets,
   - enriching alerts with MITRE ATT&CK context,
   - generating autonomous response playbooks.
2. A new production-oriented FastAPI service scaffold in `incident-engine/` that will gradually replace script-to-script local orchestration with typed APIs and stricter contracts.

The overall product direction is an AI-assisted SOC pipeline:

`traffic/features -> classification -> anomaly routing -> explainability -> incident ticket -> threat intel enrichment -> response orchestration`

## 2. Current Repository Layout

Top-level scripts and artifacts:

- `data_utils.py`
- `packet_sniffer.py`
- `traffic_classifier.py`
- `phase1_train.py`
- `phase1_adversarial_eval.py`
- `security_routing.py`
- `hybrid_engine.py`
- `production_gateway.py`
- `explainability_engine.py`
- `incident_manager.py`
- `intel_enricher.py`
- `response_core.py`
- `drift_monitor.py`
- model/report artifacts:
  - `phase1_nsl_kdd_full_rf.joblib`
  - `hardened_phase1_model.joblib`
  - `unsupervised_anomaly_detector.joblib`
  - `phase1_training_report.json`
  - `hybrid_engine_report.json`
  - `phase1_confusion_matrix.png`
  - `production_gateway_audit.log`
- generated ticket directory:
  - `incident_tickets/`
- new service scaffold:
  - `incident-engine/`

## 3. Primary Data Assumptions

The project uses the NSL-KDD dataset downloaded through Kaggle Hub and loaded from:

- `C:\Users\Lenovo\.cache\kagglehub\datasets\hassan06\nslkdd\versions\1\KDDTrain+.txt`
- `C:\Users\Lenovo\.cache\kagglehub\datasets\hassan06\nslkdd\versions\1\KDDTest+.txt`

`data_utils.py` is the canonical source for:

- dataset paths,
- NSL-KDD column names,
- attack-to-class mapping,
- feature lists,
- reusable preprocessing.

Current label taxonomy:

- `Normal`
- `Suspicious`
- `Threat`

Current model feature contract from `data_utils.py`:

- categorical:
  - `protocol_type`
  - `service`
  - `flag`
- numerical:
  - `duration`
  - `src_bytes`
  - `dst_bytes`
  - `land`
  - `wrong_fragment`
  - `urgent`
  - `hot`
  - `num_failed_logins`
  - `logged_in`
  - `num_compromised`
  - `root_shell`
  - `su_attempted`
  - `num_root`
  - `num_file_creations`
  - `num_shells`
  - `num_access_files`
  - `num_outbound_cmds`
  - `is_host_login`
  - `is_guest_login`
  - `count`
  - `srv_count`
  - `serror_rate`
  - `srv_serror_rate`
  - `rerror_rate`
  - `same_srv_rate`
  - `diff_srv_rate`

Preprocessing strategy:

- numeric: `SimpleImputer(strategy="median")` + `StandardScaler()`
- categorical: `SimpleImputer(strategy="most_frequent")` + `OneHotEncoder(handle_unknown="ignore")`

## 4. Phase 1: Detection Pipeline

### 4.1 `phase1_train.py`

This is the main supervised training pipeline.

What it does:

- builds a `Pipeline` with:
  - preprocessor from `data_utils.create_preprocessor()`
  - `RandomForestClassifier(n_estimators=300, max_depth=22, random_state=42, class_weight="balanced", n_jobs=-1)`
- supports adversarial training augmentation via ART
- serializes the hardened production model
- exports a confusion matrix image and training report JSON

Important outputs:

- hardened model artifact: `hardened_phase1_model.joblib`
- report: `phase1_training_report.json`
- confusion matrix image: `phase1_confusion_matrix.png`

Current report snapshot from `phase1_training_report.json`:

- accuracy: `0.7796`
- macro F1: `0.7788`
- weighted F1: `0.7738`
- threat recall: `0.5985`
- augmented training rows: `126229`
- adversarial samples generated: `256`

Key limitation:

- the supervised model still misses a meaningful portion of `Threat` traffic when used alone.

### 4.2 `phase1_adversarial_eval.py`

This script exists for adversarial robustness testing against the Phase 1 model. It is part of the evaluation track, not the serving path.

### 4.3 `security_routing.py`

This script evaluates operational thresholds on model probabilities.

Purpose:

- route by thresholds instead of strict argmax,
- especially to improve `Threat` recall.

Operational defaults used elsewhere in the repo:

- `threat_threshold = 0.05`
- `suspicious_threshold = 0.30`

## 5. Phase 1.5: Hybrid Detection Runtime

### 5.1 `hybrid_engine.py`

This is the current runtime-grade detection layer.

Architecture:

1. Stage 1 supervised model:
   - hardened RandomForest pipeline from `hardened_phase1_model.joblib`
2. Stage 2 unsupervised model:
   - `IsolationForest` trained only on `Normal` traffic

Routing logic:

- if `Threat` probability >= `0.05` -> `Threat`
- else if `Suspicious` probability >= `0.30` -> `Suspicious`
- else run Isolation Forest
- if Isolation Forest says anomaly (`-1`) -> override to `Suspicious`
- otherwise keep `Normal`

Isolation Forest artifact:

- `unsupervised_anomaly_detector.joblib`

Current report snapshot from `hybrid_engine_report.json`:

- accuracy: `0.7852`
- macro F1: `0.7252`
- threat recall: `0.7314`
- normal precision: `0.8362`
- selected contamination: `0.08`

Interpretation:

- hybrid routing improves threat recall relative to pure supervised prediction,
- but reduces class balance quality for `Suspicious`,
- this is currently the best operational runtime layer in the repo.

## 6. Production Runtime Wrapper

### `production_gateway.py`

This script wraps the hybrid model with latency supervision and a fallback rules engine.

Purpose:

- keep inference bounded under a latency cap,
- fail open with deterministic rules if the ML path is too slow or errors.

Key runtime behavior:

- uses a `ThreadPoolExecutor(max_workers=16)`
- default latency cap: `15 ms`
- if hybrid prediction times out or exceeds the cap:
  - write warning to `production_gateway_audit.log`
  - route to `fallback_rules_engine()`

Fallback rules:

- `num_failed_logins > 3` -> `Threat`
- `logged_in == 0 and count > 150 and srv_count > 75` -> `Threat`
- `logged_in == 0 and (count > 75 or serror_rate > 0.7)` -> `Suspicious`
- else -> `Normal`

Important note:

- this file is currently script-oriented and not yet wrapped as a service dependency in `incident-engine/`.

## 7. Explainability and Ticketing

### 7.1 `explainability_engine.py`

Purpose:

- load the hardened RandomForest pipeline,
- compute SHAP values for a single alert,
- map encoded features back to readable names,
- return top contributing features.

Designed for:

- single-instance operational explanations,
- not bulk batch SHAP workloads.

Typical output:

- predicted class,
- confidence score,
- explanation target,
- top 3 feature drivers.

### 7.2 `incident_manager.py`

This is the Phase 2 ticket generation layer.

Core object:

- `IncidentTicket` dataclass

Fields include:

- incident ID
- ingestion timestamp
- source/destination bytes
- service type
- flag
- gateway disposition
- final disposition
- disposition source
- risk score
- SHAP root cause indicators
- reduced traffic context
- optional threat intelligence block

Current behavior:

- samples high-risk NSL-KDD test rows,
- sends them through `production_gateway.process_packet_safe()`,
- adds explainability,
- enriches with threat intel,
- exports analyst-facing markdown tickets to `incident_tickets/`.

Encoding detail:

- tickets are written with `utf-8-sig` for Windows markdown compatibility.

## 8. Threat Enrichment

### `intel_enricher.py`

This script maps low-level traffic evidence to higher-level threat context.

It adds:

- MITRE ATT&CK tactic mapping
- MITRE ATT&CK technique mapping
- a simulated local threat-intel cache
- a derived severity score:
  - `Low`
  - `Medium`
  - `High`
  - `Critical`

Current deterministic mappings:

- reconnaissance / service scanning:
  - tactic: `Discovery (TA0007)`
  - technique: `Network Service Scanning (T1046)`
  - related technique: `Active Scanning (T1595)`
- DoS-like activity:
  - tactic: `Impact (TA0040)`
  - technique: `Network Denial of Service (T1498)`
- unauthorized access:
  - tactic: `Initial Access (TA0001)`
  - technique: `Brute Force (T1110)`
- privilege escalation:
  - tactic: `Privilege Escalation (TA0004)`
  - technique: `Exploitation for Privilege Escalation (T1068)`

This module also renders the markdown section:

- `### 🌐 Threat Intelligence & MITRE ATT&CK Alignment`

## 9. Autonomous Response

### `response_core.py`

This is the current automated response/orchestration layer.

Main class:

- `AutonomousResponseEngine`

It reads enriched markdown tickets, detects the MITRE mapping already written into the file, and appends response actions plus generated artifacts.

Current playbooks:

- Playbook A: DoS / Impact
  - generates `mitigate_[INCIDENT_ID].sh`
  - intended to hold `iptables` drop logic
- Playbook B: Discovery / Scanning
  - generates `quarantine_[INCIDENT_ID].rules`
  - Suricata/Snort quarantine snippet
- Playbook C: Unauthorized Access / Privilege Escalation
  - generates `access_response_[INCIDENT_ID].txt`
  - mock IAM/session revocation workflow
- fallback playbook:
  - generates `manual_review_[INCIDENT_ID].md`

Ticket mutation behavior:

- prepends:
  - `[CRITICAL ACTION: CONTAINMENT DEPLOYED IMMEDIATELY]`
  - for critical severity incidents
- appends:
  - `### 🛡️ Autonomous Response Actions & Playbooks`

Important limitation:

- response artifacts still use placeholders for live network identity, especially source IP, because current tickets do not persist full packet/network identifiers.

## 10. Monitoring and Drift

### `drift_monitor.py`

Purpose:

- compare baseline training feature distributions with production/test batches using K-S tests.

Current monitored features:

- `src_bytes`
- `dst_bytes`
- `count`
- `srv_count`
- `same_srv_rate`
- `diff_srv_rate`

Current alert rule:

- if more than 30% of monitored features drift, trigger retraining recommendation.

## 11. Legacy / Supporting Scripts

### `packet_sniffer.py`

Early packet capture component using Scapy. It belongs to the live network ingestion side, not the NSL-KDD batch training side.

### `traffic_classifier.py`

Legacy classifier-oriented script from earlier iterations. It is not the main runtime path anymore.

### `random_forest_nsl_kdd.joblib` and `random_forest_traffic.joblib`

Older artifacts from earlier experiments. The primary production-oriented artifacts are:

- `hardened_phase1_model.joblib`
- `unsupervised_anomaly_detector.joblib`

## 12. New FastAPI Service: `incident-engine/`

This is the new service scaffold that will absorb the script functionality over time.

Current structure:

```text
incident-engine/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── schemas.py
│   └── core/
│       ├── __init__.py
│       ├── analyzer.py
│       └── mitigator.py
├── Dockerfile
└── requirements.txt
```

Current status:

- `app/main.py` contains only a `/health` endpoint.
- `app/schemas.py` contains strict Pydantic v2 request/response contracts.
- `app/core/analyzer.py` and `app/core/mitigator.py` are stubs.

Pinned service dependencies:

- `fastapi==0.110.0`
- `uvicorn==0.28.0`
- `pydantic==2.6.4`

Current schema contracts:

- `IncidentRequest`
- `AnalysisResponse`
- `MitigationRequest`
- `MitigationResponse`

This service is the correct place for future API-based integration of:

- hybrid classification,
- explainability,
- ticket creation,
- threat enrichment,
- mitigation orchestration.

## 13. Recommended Integration Direction

If you are a new agent continuing work, the intended migration path is:

1. Keep `data_utils.py` as the shared source of truth for dataset and preprocessing assumptions.
2. Treat `hybrid_engine.py` as the current best detection runtime.
3. Treat `production_gateway.py` as the current resilience wrapper.
4. Treat `incident_manager.py`, `intel_enricher.py`, and `response_core.py` as the current Phase 2 business workflow.
5. Move those responsibilities gradually into `incident-engine/app/core/` behind typed FastAPI endpoints.

Suggested future service decomposition:

- `app/core/analyzer.py`
  - load model artifacts once at startup,
  - run hybrid classification,
  - return `AnalysisResponse`
- `app/core/mitigator.py`
  - translate recommended actions into playbook outputs,
  - wrap current `response_core.py` logic
- future modules likely needed:
  - `app/core/explainer.py`
  - `app/core/enricher.py`
  - `app/core/tickets.py`
  - `app/core/models.py` or `app/core/runtime.py`

## 14. Current Risks and Gaps

Important limitations in the current project state:

- live packet identity is incomplete in tickets
  - source IP, destination IP, ports, usernames, and session IDs are not fully persisted end-to-end
- the repo is still script-first
  - the FastAPI microservice has only been scaffolded, not integrated with the existing ML/response stack
- response automation is simulated
  - it generates artifacts and instructions, but does not perform real firewall, IDS, IAM, or password-reset actions
- there is accumulated ticket history in `incident_tickets/`
  - agents should distinguish fresh incident briefs from historical/generated helper artifacts
- model performance is operationally useful but not perfect
  - the hybrid layer improves threat recall, but there is still tradeoff across classes

## 15. What an Agent Should Read First

If you are entering this project midstream, read in this order:

1. `PROJECT_CONTEXT.md`
2. `data_utils.py`
3. `hybrid_engine.py`
4. `production_gateway.py`
5. `incident_manager.py`
6. `intel_enricher.py`
7. `response_core.py`
8. `incident-engine/app/schemas.py`
9. `incident-engine/app/main.py`

If working on model training specifically:

1. `data_utils.py`
2. `phase1_train.py`
3. `phase1_training_report.json`
4. `hybrid_engine.py`
5. `hybrid_engine_report.json`

If working on API/service migration specifically:

1. `incident-engine/app/schemas.py`
2. `incident-engine/app/main.py`
3. `hybrid_engine.py`
4. `incident_manager.py`
5. `intel_enricher.py`
6. `response_core.py`

## 16. Short Summary

This repo already contains a functional offline-to-operational prototype:

- train model -> `phase1_train.py`
- runtime hybrid classification -> `hybrid_engine.py`
- fail-safe gateway -> `production_gateway.py`
- explain alert -> `explainability_engine.py`
- generate incident ticket -> `incident_manager.py`
- enrich with MITRE/intel -> `intel_enricher.py`
- attach containment playbook -> `response_core.py`

The next architectural step is to turn these scripts into callable service components behind `incident-engine/`.
