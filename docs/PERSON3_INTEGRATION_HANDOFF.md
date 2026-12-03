# Person 3 — Integration Handoff

## Components
- [ ] Alert generation
- [ ] Response recommendations
- [ ] Response policy
- [ ] Safe containment workflow
- [ ] Event evidence preservation
- [ ] Process evidence collection
- [ ] Audit evidence collection
- [ ] Evidence integrity verification
- [ ] Evidence index
- [ ] Incident management
- [ ] Incident history
- [ ] Incident report generation
- [ ] Mitigation guidance
- [ ] Dashboard
- [ ] Report download

## Integration Dependencies
1. Agree on the shared event JSON schema.
2. Confirm event ID, timestamp, command, PID and PPID fields.
3. Confirm severity, confidence and risk-score types.
4. Confirm Person 2's detection-reason field.
5. Confirm response-policy thresholds with the team.
6. Test the complete event-to-incident workflow.
7. Verify evidence hashes and report references.
8. Test dashboard and report downloads.

## Safety Requirements
- Containment remains dry-run by default.
- Require authorized approval for consequential actions.
- Log proposed actions and approval decisions.
- Preserve evidence before response decisions.
- Keep a record of any approved change and rollback plan.

## Final Acceptance
- [ ] Syntax checks pass.
- [ ] Unit tests pass.
- [ ] Integration tests pass.
- [ ] Evidence verification passes.
- [ ] Dashboard routes return HTTP 200.
- [ ] Report download works.
- [ ] Shared event schema is confirmed.
