# Implementation handoff and remediation roadmap

2026-09-29. This replaces the old phase-complete roadmap. All work below is **open**. The documentation audit is complete; production hardening is not. Use [audit IDs](SECURITY_AUDIT.md) to trace changes and [product scope](PRODUCT_DIRECTION.md) to resolve scope questions.

## Current implementation status

Work packages 0, 1, the first part of 2 and a source-level slice of 3 are in progress. The SDK policy, Windows target names, CI commands and engineering bundle layout are aligned. Packaging now fails on missing executables, does not manufacture native placeholders or ingest `.env`, and labels manifests unsigned. The collector CLI has only help, version and local scan commands; it forwards the root and scan exit code without constructing daemon/hardware bootstrap. Active network, daemon/update, memory-scan, alert/report, hardware-vendor stub and agent-side Dock/NVD surfaces are excluded from the collector build. Service installation is retired and fails closed. USB preparation is non-destructive: it verifies an engineering manifest, requires Windows to report removable media, and copies into a new versioned directory.

The VAX1 import path now bounds traversal, file and plaintext size, time, schema collections and required fields; it records source hash and low-trust provenance and rejects a reused scan ID with changed content. A shared definition reader now requires bounded exact bytes, a detached ECDSA publisher signature, key ID, validity window and sequence. The built-in publisher trust store is deliberately empty until a real key ceremony and reviewed release add a public key. NVD downloads are saved only as untrusted candidates; fabricated fallback rules and the local HMAC publication claim are removed.

Evidence schema 2 retains installed software, services, scheduled tasks and explicit module outcomes. Checks execute against isolated snapshots under one monotonic overall deadline, so failed or timed-out work cannot mutate the returned evidence. `netstat.exe` and `schtasks.exe` are resolved from the Windows system directory, have bounded output and are killed on cancellation. Result publication uses a same-directory temporary file, flush and atomic rename; identity collisions fail instead of overwriting evidence. Runtime proof on supported Windows versions, non-cancellable WMI process isolation and media-removal tests remain open.

Completion remains unproven until clean Windows CI and packaged CLI/packet-capture tests run. `.env` is now ignored and removed from the current index while the local file remains intact; its prior contents still require private classification, rotation if used, and history remediation. [ADR-001](ADR-001-TRUST-AND-MIGRATION.md) defines recipient-key custody, publisher/issuer separation and VAX1 migration. Work package 2 remains incomplete: the VAX1 writer still uses the file token, no publisher key is provisioned, sequence persistence is not implemented, database protection is unresolved and VAX2 does not exist yet.

## Rules for the implementing model

Read README, PRODUCT_DIRECTION, SECURITY_AUDIT and ARCHITECTURE first. Inspect the current branch and local changes; preserve unrelated reports and local configuration. Do not run formatting, service installation, real network probes or credential validation as tests. Work in reviewable changes with focused regression tests. Do not implement the entire roadmap in one rewrite.

For each change report: problem and affected entry points, chosen contract, implementation/removal, test evidence, compatibility/migration consequences and remaining risks. Keep confirmed defects separate from hypotheses. Never mark an item complete based only on a mock passing or an exception being swallowed. Update docs when behavior changes, without restoring unsupported production claims.

## Ordered work packages

| Order | Work / audit IDs | Concrete change | Acceptance and dependencies |
|---|---|---|---|
| 0 | Reproducible baseline / A15, A17, A18 | Align project, CI and release targets; pin SDK; inventory dependencies; privately classify/rotate tracked keys; establish test baseline | Clean Windows restore/build/test and redacted advisory/secret reports. No package contains mocks or secrets. No production readiness inferred from build success |
| 1 | Reduce unsafe scope / A05, A13–A17 | Baseline local-only scan; remove daemon/service/update/HID promises and dormant feature surfaces; make help/version side-effect free; propagate exit status | Packaged CLI tests, zero baseline egress, no service/registry configuration changes. Requires baseline; do not wire dormant updater to “finish” it |
| 2 | Contracts and trust / A01–A03, A08, A13 | Version evidence/envelope/definitions; choose recipient-key custody and issuer enrollment; unify pack verification, root validation and bounded import; protect storage | Wrong issuer/key/tamper/rollback/size/path cases fail safely. Preserve a recovery/migration path for existing data. Requires written trust decisions |
| 3 | Collection correctness / A06, A09, A12 | Global deadline, trusted subprocess paths, complete retained inventory, immutable snapshots and explicit module outcomes | Hung checks cannot mutate returned results or leave probes/children running; evidence round-trip, disk-full/removal and partial-result tests. Uses package 2 contracts |
| 4 | Assessment correctness / A02, A07, A16 | One Dock sync path; remove fabricated rules; reviewed applicability and offline reassessment; pin remediation to assessment pack | Adjudicated affected/unaffected/unknown fixtures; complete pagination/retry/checkpoint tests; interrupted sync cannot replace last good pack. Uses retained evidence |
| 5 | Useful triage and safe output / A04, A10, A11 | Stable findings, expiry-aware queries, monotonic freshness, evidence-linked verification, owner/action workflow; escaped exports and bounded DB concurrency | Repeated/out-of-order scan, recurrence, expiry and concurrent import/export tests; malicious strings remain data. Depends on assessment identity |
| 6 | Measured efficiency and pilot | Remove remaining unused dependency paths; benchmark; qualify exact Windows/OT matrix; run field failure drills | All release gates evidenced; operator and plant owner approve a bounded pilot. Expand only after pilot feedback |

## Keep, consolidate, remove or defer

| Area | Recommended disposition | Proof before deleting/replacing |
|---|---|---|
| Host inventory checks, authenticated result processing, transactional import | Keep and repair | Preserve behavior with valid/invalid fixtures; add missing evidence and failure semantics |
| `AgentBootstrap`, daemon console, `InstallService.ps1`, target self-update | Remove from portable production path; keep history in Git | Search callers/scripts/tests and CLI UI affordances; verify clean portable artifact and no service contract remains |
| Hardware vendor stubs and MOCK | Test-only mocks; defer real adapters until SDK/hardware qualification | No production selection of MOCK; working enrolled key path and migration before removing existing readers |
| `CipParser`, `Dnp3Parser`, test BACnet, YARA scaffolding | Remove from release/dependencies or clearly separate experiment | No threat-detection promises or fake success tests remain; no native placeholder payloads |
| Agent-linked NVD/SQLite source and alert/report helpers | Move required analyst behavior to Dock; delete unused agent paths | Build and dependency graph prove collector no longer needs them; retain any actual public artifact contract deliberately |
| Two NVD sync implementations and multiple definition readers | Consolidate into one tested Dock pipeline and shared validation policy | Preserve source provenance, cancellation, pagination and rejected-pack behavior |
| NET35 branches, legacy parser/crypto, cancellation stub | Remove unsupported build paths after checking migration needs | Repository reference search, current wire-format fixtures and platform support decision; no unsupported zero-key/plaintext fallbacks |
| USB preparation scripts | Replace with safe non-destructive preparation; isolate optional provisioning | Disk identity and preflight failure tests without touching real disks |
| Bootstrap scaffolding and generated report files | Review ownership and usage first | Preserve user-authored/untracked material. Do not delete reports or source as “unused” merely because not compiled |

## Efficiency plan

Measure a representative small/large inventory, repeated imports and an intelligence refresh on specified hardware first. Record p50/p95 duration, peak working set, CPU, bytes read/written, database statements and UI responsiveness. Approve budgets in the PR before optimization; retain the measurements with fixtures and versions.

Prioritize bounded streaming file enumeration, bounded payload buffers, one accepted import per content hash/issuer, prepared inserts within a transaction, operation-scoped pooled connections, paginated UI queries, and indexes justified by query plans. Index normalized product candidates to avoid scanning every software entry against every rule; correctness fixtures must remain identical. Commit intelligence pages and checkpoints together and refresh modified windows instead of repeatedly crawling all records.

Do not optimize by hiding failures, skipping signature verification, discarding provenance, parallelizing fragile endpoint probes, or shrinking input limits without a documented partial-result path. A fast empty result is not a successful assessment.

## Change sequencing and migration

Write schema/envelope fixtures before replacing readers. Back up the database with a tested restore path; migrate transactionally and preserve original raw evidence with its trust classification. Older VAX1 imports must never be relabeled as enrolled/trusted solely because they decrypt. New matching logic creates versioned assessments instead of overwriting historic conclusions. Release format changes only after cross-version and rollback/recovery tests.

## First assignment to the next model

Start with work package 0 and a separate package 1 change. Establish what actually builds and runs on Windows, correct CI/package targets, remove fake release-success conditions, and constrain the baseline to local collection. Include adversarial exit/path/egress checks. Document unresolved key ownership as a blocker; do not invent a hardware integration or merely hide the warning. Proceed to package 2 only with an explicit, reviewable trust and migration design.

## Verify the VaxDrive USB throughout a plant visit

Proposed work for VaxDrive-issued collector media. Follow the existing work package order. Establish the Windows baseline in packages 0 and 1, agree on signing and import contracts in package 2, then qualify the full visit in package 6. Carry the existing collector CLI, non-destructive USB preparation, VAX1 reader, Dock triage and exports through the same regression tests. Keep unsigned engineering builds available for development.

### Before the visit — issue the USB from VaxDock

1. At release time, produce a manifest listing the collector version, release sequence, target platform, and every file in the release directory with its relative path, byte length and SHA-256 hash. Sign the manifest with a publisher key held off the USB. Use the existing [bundle contract](AirGapBundleManifest.md) and [trust and migration decisions](ADR-001-TRUST-AND-MIGRATION.md).
2. Give Dock the trusted public key through a separate installation or enrollment step. On issue, verify the signature and the site's approved release sequence. Use the existing preparation flow to copy into a new directory. Read the copy back and check the exact file set, including the launcher and its dependencies. Keep writable results outside that directory.
3. After verification succeeds, record a visit ID, media asset label, operator, destination, issue time and signed manifest digest in Dock. Show the verified release version. If preparation fails, show the reason and leave the visit unissued. Use the asset label to track custody. Labels and USB serial numbers can be copied.

**Acceptance.** Issue a valid release offline. Repeat with a changed executable and matching replacement hash list, an unknown signer, an old release below the site minimum, an extra file, and removal during copying. Each failed case must leave existing USB files intact and produce no successful issue record.

### At the plant — verify the copy that will run

1. For sites that permit it, plant IT installs a checker and trusted publisher keys on the Windows endpoint before the visit. The operator starts this checker from the host. The USB supplies the release files.
2. Copy the release into a fresh host directory protected against changes by ordinary users. Verify the complete staged copy and launch the collector from that directory only after verification succeeds. Reject unexpected files, unsafe paths and links that could redirect reads or writes. Keep existing scan arguments, output destination, cancellation and exit status working.
3. Record where verification happened, the release digest, the outcome and any failure reason. At sites that prohibit the checker or local staging, retain the existing operator workflow and show “Last verified at Dock” with the issue time. Keep endpoint-reported events identifiable as such when Dock imports them.

**Acceptance.** On an offline Windows test host, change a file after issue, swap or unplug the USB during staging, and interrupt the checker before launch. A partial or unverified collector must never start. For a valid run, confirm the collector uses the verified staged files, returns its normal exit status and produces importable evidence. Document local writes and cleanup after success, failure or power loss.

### After the visit — check the return and import evidence

1. In Dock, select the original visit and compare the returned release directory with the signed manifest recorded at issue. Show added, missing and changed files. Record incomplete inspection if media is removed. Keep the original issue record available.
2. Inspect results as untrusted input through the existing bounded importer. Record the return check separately from the evidence import. If the release changed, flag the visit for review and retain the evidence provenance. A successful import alone must never clear that flag.
3. Show the analyst the issued version, last verification location, returned release condition, and completed, partial or failed collector checks. Keep prior VAX1 imports readable, including records created before visit IDs existed. Show unavailable visit details as unknown.

**Acceptance.** Exercise an unchanged return, changed collector, missing results, full disk, interrupted import, repeated return and reused scan ID with different content. Retrying a return must preserve the original issue record and avoid duplicate evidence. Verify that existing triage and exports can still read both historical and newly associated scans.

### Decisions and evidence required before the pilot

- **Release owner and plant IT** must agree who holds the signing key, how sites enroll replacement keys, and how disconnected hosts receive revocations and minimum release versions. Test key rotation and document how an operator recognizes stale trust information.
- **Plant IT** must identify which endpoints allow installation and staging, the permitted privileges, local storage budget and cleanup policy. Exercise both endpoint verification and Dock-only verification with operators.
- **Hardware owner** must qualify the actual USB model, available write protection and writable result layout. The signed release check covers the collector files. Malware inspection of arbitrary media, device firmware assurance and endpoint-wide USB blocking each require separate controls.
- **Release gate.** Run an issue-to-return drill on representative hardware and retain the Windows build, release digest, verification outcomes, elapsed time, observed host writes and network traffic. Repeat with a historical evidence fixture and confirm the analyst can still complete the existing review workflow.
