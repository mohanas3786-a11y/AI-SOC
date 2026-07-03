# Incident 939da34d-abb3-41e8-baa7-cff5d4c90ce3

**Ingestion Timestamp:** `2026-07-03T14:17:35.570247+00:00`
**Disposition:** `Threat`
**Disposition Source:** `Supervised Threshold`
**Risk Score:** `0.9994`

## Traffic Metadata

| Field | Value |
| --- | --- |
| Source Bytes | `0.0` |
| Destination Bytes | `0.0` |
| Service Type | `private` |
| Flag | `REJ` |

## Root Cause Indicators

1. `diff_srv_rate` with impact `+0.134036`
2. `count` with impact `+0.102876`
3. `srv_count` with impact `+0.076222`

### 🛡️ Autonomous Response Actions & Playbooks

**Selected Playbook:** `Fallback Playbook - Human Escalation`
**Response Artifact:** `manual_review_939da34d-abb3-41e8-baa7-cff5d4c90ce3.md`
**Execution Summary:** Generated a manual review brief because the alert did not match a supported autonomous containment family.

**Response Actions**
- No deterministic playbook matched MITRE tactic `Unknown` (`Unknown`).
- Generated analyst handoff note: `manual_review_939da34d-abb3-41e8-baa7-cff5d4c90ce3.md`