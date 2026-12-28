# VaxDrive

Portable evidence collection and offline assessment for Windows OT assets.

**Engineering status, 28 December 2026.** A physical USB checkout, local Agent scan, encrypted archive, cleanup and visit closure passed on one Windows lab machine. The preferred field deployment uses a signed local Agent and a data-only USB. Separate OT workstation qualification and independent Windows ejection confirmation remain open. See the [lab verification](docs/FIELD_QUALIFICATION.md) and [deployment guide](docs/SETUP.md#install-the-local-start-scan-shortcut).


## Product purpose

Help an analyst answer: **What is installed, what changed, which exposures are supported by evidence, and did the approved remediation work?** Collect once during an authorized visit; retain evidence in VaxDock and reassess it when reviewed intelligence changes. This is the proposed direction, not a claim that all of these capabilities exist today.

- **VaxAgent:** operator-launched Windows collector. The managed deployment uses a locally installed Agent with a checked-out USB.
- **VaxDock:** Windows WPF application for importing results, reviewing findings, and exporting reports.
- **VaxDrive:** the removable-media workflow, not a hardware security boundary by itself.

The current projects target `net10.0-windows`. Legacy XP/Windows 7 support is not implemented by the project configuration. The baseline collector build excludes the active PLC/network surface, daemon/update paths and other unfinished enterprise scaffolding. Packaged zero-egress behavior still requires Windows packet-capture verification. The default `--scan` still uses the readable media token for VAX1. The opt-in `--scan-vax2 [drive-root]` path encrypts results for an enrolled Dock recipient without using that token. The normal screened Dock import accepts both formats. See [VAX2 certificate enrollment](docs/SETUP.md#vax2-recipient-certificate-enrollment).

## Read in this order

[Product delivery plan](docs/DELIVERY_PLAN.md) covers users, USB custody, offline assessment, cloud synchronization and release tests.

1. [Product scope and success criteria](docs/PRODUCT_DIRECTION.md)
2. [Security audit and entry-point inventory](docs/SECURITY_AUDIT.md)
3. [Current and target architecture](docs/ARCHITECTURE.md)
4. [Trust and migration decision](docs/ADR-001-TRUST-AND-MIGRATION.md)
5. [Implementation handoff and ordered changes](docs/ROADMAP.md)
6. [Release checks and evidence requirements](docs/HardeningChecklist.md)
7. [Development setup](docs/SETUP.md), [onboarding](docs/ONBOARDING.md), and [hardware qualification](docs/HARDWARE_REQUIREMENTS.md)
8. [Field operations](docs/FieldOpsGuide.md), [incident handling](docs/IncidentRunbook.md), and [bundle contract](docs/AirGapBundleManifest.md)

## Current limitations

The compiled baseline includes host inventory checks, AES-GCM/HMAC result handling, SQLite import, WPF triage, and NVD retrieval in Dock. Schema v2 retains installed software, services, scheduled tasks and explicit module outcomes. Assessment depends on validated publisher-signed definitions, and Dock saves NVD downloads as candidates for review. Ordinary VAX2 import records recipient-only provenance. For a reserved visit, Dock also verifies the signed workstation receipt and archives the matching encrypted result before cleanup. Full database protection and the complete field workflow still require qualification. Deferred enterprise source remains in the repository but is excluded from the collector artifact.

A valid cryptographic tag proves possession of a key, not that a compromised host reported truthful evidence. Read-only queries can still burden a fragile endpoint. No clean bill of health, firmware integrity guarantee, or malware-free claim should be inferred from a scan.

## Development

Use a disposable Windows development environment and the project-specific commands in [SETUP](docs/SETUP.md). Service installation is retired. USB preparation is a non-destructive engineering copy and does not confer field approval. No real credentials belong in the repository; `.env` is ignored and no longer tracked in the current index, but repository history still requires review and any used values must be rotated.

Historical release notes remain in [CHANGELOG](docs/CHANGELOG.md); they are not release acceptance evidence.
