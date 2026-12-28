# Developer onboarding

For current USB evidence and deployment gates, see [lab qualification](FIELD_QUALIFICATION.md) and the [local Start Scan workflow](SETUP.md#install-the-local-start-scan-shortcut).

The project is a prototype being narrowed into an offline evidence and remediation workflow. Start with [PRODUCT_DIRECTION](PRODUCT_DIRECTION.md), [SECURITY_AUDIT](SECURITY_AUDIT.md), [ARCHITECTURE](ARCHITECTURE.md), then the ordered [ROADMAP](ROADMAP.md).

The current source does not fulfill historic promises of hardware-bound keys, passive-only scanning, legacy Windows support, complete YARA detection or production signing. Treat comments such as “trap avoided” and historical checked milestones as hypotheses to verify against code and tests.

Repository responsibilities: VaxAgent contains local collectors and result output; VaxDock contains WPF review, import and SQLite storage; Models contains linked shared types; Tests contains xUnit suites; build/scripts contain inconsistent packaging/provisioning paths to repair. Hardware currently contains a launcher and marker, not a qualified autonomous launch system.

Use [SETUP](SETUP.md) for the lab baseline. Keep changes small and traceable to audit IDs. Write regressions that fail on the actual defect, including positive cases so empty/stub implementations cannot pass. Preserve existing evidence and compatibility explicitly when changing formats. Remove unused capabilities only after reviewing callers, dependencies, tests and artifact contracts.

A collector's successful execution is not a security conclusion. A signature is not proof of truthful observations. A passing unit test is not plant qualification. The [release gates](HardeningChecklist.md) define the evidence needed to change those claims. The previously referenced SENIOR_ENGINEER_TRAPS document is absent; this guide no longer relies on it.
