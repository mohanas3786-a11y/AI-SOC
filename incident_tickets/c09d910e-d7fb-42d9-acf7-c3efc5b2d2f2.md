# Incident c09d910e-d7fb-42d9-acf7-c3efc5b2d2f2

**Ingestion Timestamp:** `2026-07-03T14:15:43.106789+00:00`
**Disposition:** `Threat`
**Disposition Source:** `Supervised Threshold`
**Risk Score:** `1.0000`

## Traffic Metadata

| Field | Value |
| --- | --- |
| Source Bytes | `0.0` |
| Destination Bytes | `0.0` |
| Service Type | `private` |
| Flag | `S0` |

## Root Cause Indicators

1. `flag=S0` with impact `+0.133499`
2. `serror_rate` with impact `+0.092096`
3. `srv_serror_rate` with impact `+0.061602`

### 🛡️ Autonomous Response Actions & Playbooks

**Selected Playbook:** `Fallback Playbook - Human Escalation`
**Response Artifact:** `manual_review_c09d910e-d7fb-42d9-acf7-c3efc5b2d2f2.md`
**Execution Summary:** Generated a manual review brief because the alert did not match a supported autonomous containment family.

**Response Actions**
- No deterministic playbook matched MITRE tactic `Unknown` (`Unknown`).
- Generated analyst handoff note: `manual_review_c09d910e-d7fb-42d9-acf7-c3efc5b2d2f2.md`