# LOTL-Detector — Person 3 Implementation

## 1. Responsibilities
- Incident management
- Alert generation
- Risk-based response recommendations
- Forensic evidence preservation
- Incident reporting
- Mitigation guidance
- Dashboard integration

## 2. Incident Response Workflow
1. Receive detected event.
2. Generate an alert.
3. Evaluate response policy.
4. Generate a response recommendation.
5. Preserve original event evidence.
6. Collect process evidence.
7. Collect audit evidence.
8. Create an incident.
9. Record incident history.
10. Register evidence.
11. Verify evidence integrity.
12. Generate incident report.

## 3. Evidence Preservation
- Original event evidence is stored under storage/evidence.
- SHA-256 hashes support integrity verification.
- Evidence files must not be silently overwritten.
- Process and audit evidence are collected separately.

## 4. Response Levels
- LOW: Log and monitor.
- MEDIUM: Generate an alert and investigate.
- HIGH: Preserve evidence and request authorized review.
- CRITICAL: Prioritize evidence preservation and urgent authorized review.

## 5. Containment Safeguards
- Dry-run by default.
- Explicit authorized administrator approval required.
- Record proposed actions and their outcomes.
- Preserve audit history.
- Provide a rollback plan for any approved change.

## 6. Reporting
Incident reports include:
- Incident and event IDs
- Severity and confidence
- Risk score
- Detection reason
- Response recommendation
- Evidence references and verification status
- Incident status and timeline

## 7. Verification Requirements
A feature is complete only after:
- Syntax checks pass.
- Unit tests pass.
- Integration tests pass.
- Evidence integrity checks succeed.
- Dashboard routes work.
- Reports can be downloaded.
