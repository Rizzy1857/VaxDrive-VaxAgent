# Release hardening and validation gates

See the [December Windows trials](FIELD_QUALIFICATION.md) for the initial ejection failures, the subsequent removable-drive tests and the remaining release gates.

2026-09-29. **All gates are unverified/open.** Checkboxes are not evidence by themselves. For each gate record commit, exact artifact hash, environment, command/test, result, reviewer and residual risk. Map failures to [SECURITY_AUDIT](SECURITY_AUDIT.md). A waiver cannot convert an unimplemented security boundary into a supported feature.

## G0 — Reproducible supply chain

- [ ] Clean supported Windows build, both test projects and packaged CLI pass with one pinned SDK/target matrix.
- [ ] Native-command failures, absent outputs and placeholder binaries fail packaging; code signing and publisher verification are demonstrated on the shipped bytes.
- [ ] SBOM covers transitive/native dependencies; current advisory scan and full-history secret scan have reviewed results. Tracked key exposure is classified and used keys rotated.
- [ ] Release includes no development keys, test-only MOCK providers, fake parsers, or unapproved executable content.

## G1 — Operational containment

- [ ] Baseline packet capture shows no agent-originated traffic, including DNS/syslog; no driver/service install or intentional host configuration write occurs.
- [ ] Operator invocation, privilege requirements and all intentional/OS-generated artifacts are documented on each qualified platform.
- [ ] Global deadline and cancellation tests prove no late result mutation or surviving child process; disk-full, read-only media and surprise removal return explicit failure/partial states.
- [ ] Qualify checkout, scan and closure on the approved Windows and USB models. Repeat with an open file and a standard employee account. Check that an ejection retry leaves the saved bytes unchanged, that a replacement device is never ejected and that Windows confirms removal before the operator sees permission to unplug.
- [ ] Leave the Dock confirmation open, then reconnect the drive after a confirmed ejection. Repeat with a replacement drive. Verify that the previous confirmation disappears and the current role sees the correct next action.
- [ ] Trusted executable resolution rejects current-directory/PATH lookalikes. Root containment rejects sibling-prefix, traversal, rooted, UNC and reparse cases before any write.
- [ ] Experimental network profiles, if present, require explicit targets and separately approved lab traffic/impact evidence.

## G2 — Trust and hostile inputs

- [ ] Unknown drive/issuer cannot self-enroll. Key custody, backup, rotation, revocation and recovery are exercised; no target can decrypt historical evidence under the chosen design.
- [ ] Definitions are authenticated at every consumer; wrong-key, tamper, expiry and rollback tests produce unavailable assessment, not clean status.
- [ ] Envelope tests cover magic/version/length boundaries, truncation, bit flips, wrong keys, unsupported algorithms and malformed authenticated JSON. Legacy trust is visibly distinct.
- [ ] File bytes/count/depth/time and record/string bounds apply before expensive allocation; hostile tree, sparse file and reparse-point tests stay within approved limits.
- [ ] Missing required fields cannot be supplied by model defaults. Duplicate IDs with changed payloads and implausible timestamps are handled explicitly.
- [ ] Quarantine evidence has content identity and failure reason, controlled retention and no automatic execution/opening.
- [ ] If updates remain, exact-byte publisher signatures, all-file verification, protected staging, anti-rollback and interruption recovery pass; flag files alone cannot authorize activation.

## G3 — Assessment and workflow correctness

- [ ] Complete inventory survives scan→encrypt→import→reassessment; unsupported or failed modules remain visible and do not count as success.
- [ ] Adjudicated positive/negative/unknown CVE fixtures cover version boundaries, patch applicability and configuration logic; no fabricated CVEs/ranges remain.
- [ ] Repeated, stale and out-of-order scans cannot inflate current findings or regress LastSeen; unavailable evidence cannot imply remediation.
- [ ] Exceptions resurface automatically at expiry; recurrence reopens review; verification references adequate later evidence and a reviewer.
- [ ] Source advisory, evidence, matcher and intelligence versions explain every finding and remediation card.
- [ ] Sync tests cover pagination, rate limiting, cancellation, missing metrics, partial failure and atomic checkpoint/pack publication.

## G4 — Analyst workstation and output

- [ ] Concurrent import/UI/export tests pass with operation-scoped DB connections and bounded writers; failed migrations are visible and recoverable.
- [ ] Storage ACLs, encryption claims, WAL/backups, retention and restore are verified. Wrong/no-key reads fail wherever encryption is claimed.
- [ ] Every exported cell/string handles formula, delimiter, quote, CR/LF and HTML injection cases in supported viewers.
- [ ] Logs avoid secrets and bound untrusted strings; output authenticity labels match actual verification. Failure to write audit data is visible.

## G5 — Qualification and release decision

- [ ] True packaged end-to-end test: collect known lab inventory → import → explain findings → record action → rescan → verify closure → export and restore backup.
- [ ] Representative performance/endpoint-impact budgets and results are recorded; no unsupported “90 seconds” or legacy compatibility claims remain.
- [ ] Tests cannot pass by swallowing platform exceptions or asserting only on mocks. Platform skips are explicit and leave qualification pending.
- [ ] Security reviewer retests every relevant entry point; plant owner approves the exact pilot profile/hardware/artifact.

Unit tests establish contracts; Windows integration tests establish OS behavior; package tests establish shipped behavior; lab/plant qualification establishes operational suitability. None replaces the others. No such runtime qualification was performed in the September source audit.
