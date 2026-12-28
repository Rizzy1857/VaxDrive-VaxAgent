# Implementation handoff and remediation roadmap

Updated 2026-12-18. Start with the [GPT-6.2 Sol (specialized) handoff](#gpt-62-sol-specialized-handoff). The registered USB pilot is in development. Field qualification is open. Use [audit IDs](SECURITY_AUDIT.md) to trace changes and [product scope](PRODUCT_DIRECTION.md) to resolve scope questions.

For the next M5 and M7 changes, follow the [NVD review roadmap](NVD_REVIEW_ROADMAP.md). See the [product delivery plan](DELIVERY_PLAN.md) for feature coverage, milestones M0–M9, acceptance tests and recovery. The numbered engineering packages below remain the technical dependencies.

## USB security priorities from the December meeting

The 28 December lab trial verified one complete physical USB checkout, scan and return on a single Windows machine. Short checkout codes and the local Start Scan entry point are implemented. Next qualify signed deployment and wrong-workstation rejection across two disposable Windows machines. See the [lab evidence](FIELD_QUALIFICATION.md) and [setup guide](SETUP.md#install-the-local-start-scan-shortcut).

**Implementation update.** Checkout now generates a visit-specific code. The field collector checks the signed visit, assigned workstation and expiry and produces a VAX2 result with a signed receipt. Field-only employees see simplified USB actions. The scanner gate captures bounded findings and persists volume holds for administrator review and rescan. See [operator setup](SETUP.md#using-a-signed-field-visit).

**Remaining qualification and integration.** Test the Windows certificate path and live scanner output across languages. Qualify endpoint file quarantine, offline time enforcement and physical locking separately. Exercise interrupted publication, stale visits, lost codes and safe removal on actual hardware. The pilot currently permits one result per visit and uses the workstation clock.

The signed checkout introduced in `b11ad3e` is a separate dashboard action. **Update USB** handles screening, package checks and return processing. **Check out USB** reserves a visit and publishes the signed authorization for the configured workstation. Dock requests removal after code acknowledgement and final closure. Agent requests it after saving signed evidence. Simulated tests cover retries, replacement, shared disks and unconfirmed removal. Verify permissions and driver behavior on Windows before field use.

| Order | Deliverable | Acceptance evidence |
|---|---|---|
| 1 | Scanner feedback and incident details | Initial dashboard progress shows each configured scanner during pilot operations. Next, collect bounded scanner findings, including relative path, threat name, engine, time, action and severity when available. Preserve distinct outcomes for detection, unavailable scanner, cancellation, media replacement and incomplete inspection. Test localized output, duplicate findings and missing details. |
| 2 | Isolate suspected media and files | Persist a quarantine hold on detected media across restart. Block checkout and preparation, alert an administrator and preserve evidence. Optional [Defender remediation](SETUP.md#automatic-isolation-and-removal) now records the request outcome and detecting engine rescan. Confirm actual quarantine through endpoint history. Managed ClamAV can independently isolate confirmed files into the encrypted Dock vault. Verify Windows DPAPI recovery, deployed scanner output and removal by handle on disposable USB media. Defender action attribution remains open. Require a clean rescan plus authorized release. Test failed isolation and false-positive review using safe fixtures. Scanner errors block the operation pending retry. |
| 3 | Administrator-defined expiry | Dock reads DurationMinutes and signs the earliest applicable expiry. Next enforce it in the field launcher before every scan, show remaining time, warn before expiry and require Dock reissue afterward. Test the exact deadline, stale policy, clock rollback and recovery of late returns. Keep overdue visits visible until reconciled. |
| 4 | One random access code per visit | Bind authorization to the employee, media and visit. Use a reviewed cryptographic design, secure randomness and protected key storage. Deliver the code once through the authorized operator flow before eject. Exclude plaintext codes from storage, logs and reports. Test incorrect codes, retry limits, expired visits, reissue and administrator recovery. |
| 5 | Simplify the employee view | Show assigned USB, scan status, checkout, return, remaining time and personal visit history. Keep detailed incident handling, policy, registration and publishing behind their respective role checks. Test both visibility and direct service access. |

**Enforcement boundary.** A signed deadline can restrict new assessments when checked by a trusted launcher. Whole-drive denial in Explorer after a disconnected deadline requires separately qualified device or endpoint enforcement and trustworthy time. Validate unplugged expiry, reconnect on another machine, already-open files and late evidence recovery before promising that capability. Preserve recoverable results on expiry. Keep AutoRun and AutoPlay disabled by host policy.

## Product-based definition review

Start with the 355 CVEs saved on 15 December. Only 24 have one suggested product and numeric bounds. Another 64 offer at least one bounded choice. The other 267 need investigation. The saved candidates alone cannot explain why those fields are missing.

| Order | Milestone | Deliverable | Completion check |
|---|---|---|---|
| 1 · Next | M5 | Refresh previously downloaded IDs and keep the NVD configuration data | Account for all 355 IDs, reproduce suggestions offline and recover from a failed page |
| 2 | M5 + M7 | Group CVEs by the products a site uses | Show the rules affected by each mapping and retain separate ranges and conditions |
| 3 | M5 + M7 | Add affected-version data from the issuing organization | Show the source of each field and send conflicting or unsupported ranges for review |
| 4 | M7 | Preview changes against saved inventory before signing | Compare the preview with Agent results and explain every difference on the reviewed fixtures |

Use local files and test keys throughout these phases. Keep production certificate checks and physical checkout in their existing qualification tracks. Follow the [review plan](NVD_REVIEW_ROADMAP.md) for fixtures and acceptance criteria.

## Current implementation status

Work packages 0, 1, the first part of 2 and a source-level slice of 3 are in progress. The SDK policy, Windows target names, CI commands and engineering bundle layout are aligned. Packaging now fails on missing executables, does not manufacture native placeholders or ingest `.env`, and labels manifests unsigned. The collector CLI has only help, version and local scan commands; it forwards the root and scan exit code without constructing daemon/hardware bootstrap. Active network, daemon/update, memory-scan, alert/report, hardware-vendor stub and agent-side Dock/NVD surfaces are excluded from the collector build. Service installation is retired and fails closed. USB preparation is non-destructive: it verifies an engineering manifest, requires Windows to report removable media, and copies into a new versioned directory.

The VAX1 import path now bounds traversal, file and plaintext size, time, schema collections and required fields; it records source hash and low-trust provenance and rejects a reused scan ID with changed content. A shared definition reader now requires bounded exact bytes, a detached ECDSA publisher signature, key ID, validity window and sequence. Both applications read publisher keys and a minimum sequence from Windows machine policy. Deployment and persistence of the highest accepted sequence still need verification. See [managed security policy](SETUP.md#managed-security-policy). NVD downloads are saved only as untrusted candidates; fabricated fallback rules and the local HMAC publication claim are removed.

Evidence schema 2 retains installed software, services, scheduled tasks and explicit module outcomes. Checks execute against isolated snapshots under one monotonic overall deadline, so failed or timed-out work cannot mutate the returned evidence. `netstat.exe` and `schtasks.exe` are resolved from the Windows system directory, have bounded output and are killed on cancellation. Result publication uses a same-directory temporary file, flush and atomic rename; identity collisions fail instead of overwriting evidence. Runtime proof on supported Windows versions, non-cancellable WMI process isolation and media-removal tests remain open.

Completion remains unproven until clean Windows CI and packaged CLI/packet-capture tests run. `.env` is now ignored and removed from the current index while the local file remains intact; its prior contents still require private classification, rotation if used, and history remediation. [ADR-001](ADR-001-TRUST-AND-MIGRATION.md) defines recipient-key custody, publisher/issuer separation and VAX1 migration. Work package 2 remains incomplete: the VAX1 writer still uses the file token, no publisher key is provisioned, sequence persistence is not implemented, database protection is unresolved and VAX2 is available through explicit Agent collection and screened Dock import. Recipient enrollment, recovery qualification, production issuer enforcement and default migration remain open. See [VAX2 certificate enrollment](SETUP.md#vax2-recipient-certificate-enrollment).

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

## GPT-6.2 Sol (specialized) handoff

**Next development task — enrollment and revocation with local fixtures.** Work from the current .NET 10 checkout. No physical USB is available. Use temporary directories, isolated SQLite databases, synthetic records and ephemeral keys. Keep test adapters in the test projects. Production code must reject arbitrary folders as removable media.

1. Inspect staged, unstaged and untracked work, including `Shared/Usb/SignedUsbRecords.cs`. Preserve existing changes and the local ignored environment file. Read the [trust decisions](ADR-001-TRUST-AND-MIGRATION.md) and [setup guide](SETUP.md). Record baseline build and test results for both applications. Report blocked restores and the actual test count.
2. Trace `VaxDock/Services/DriveDetector.cs`, `UsbMalwareGate.cs`, `Views/Dashboard.xaml.cs` and `Data/DatabaseBootstrap.cs`. Keep the pilot opt-in during development. Add explicit operator enrollment and a registry view with media ID, asset label, enrollment time, status, last visit and revocation reason. Require separate confirmation for enrollment. A failed lookup must never enroll a drive.
3. Add an additive migration and transactional history for active, lost and revoked registrations. Associate each issue with a distinct visit ID, operator, destination and one assigned workstation. Store the signing key ID, exact manifest, digest, issue sequence and expiry. Use unique constraints and idempotent retries. Preserve historical VAX1 provenance and validate backup and restore with fixtures.
4. Route **Update USB** through the registry check. Reject unknown, ambiguous, revoked, expired or changed media. Bind the decision to the selected volume throughout the operation. Treat a copied registration certificate as a clone risk. Record the limits of the selected identity proof and keep field clearance blocked until the required proof, signing and scanner policies exist.
5. Add regression tests for restart persistence, duplicate registration, lost and revoked media, concurrent updates, swapped volume, missing trust information, failed migration and fallback into legacy auto-import. Check that denied operations make zero media writes. Report the files changed, tests executed, failures and remaining hardware checks.

**Continue in reviewable increments.** After registration, implement protected storage and VAX2 recovery fixtures, then signed issue and return verification, the workstation shortcut, and finally archive cleanup and ejection. Exercise each increment through its normal entry point. Keep physical ejection, actual removal, endpoint policy enforcement and OT performance claims pending a hardware drill. The portable collector option is a separate deployment track.

## Registered USB and workstation shortcut pilot

**Proposed, 2026-12-14.** Start with a data-only USB and a locally installed collector on approved Windows OT workstations. The portable collector design below remains a separate deployment option. Each phase requires its own review and acceptance evidence. All phases are open.

**Implementation status.** The shared verifier accepts signed issue manifests and workstation receipts, checks enrollment and sequence inputs, and verifies the hashes of staged files. The initial format covers one encrypted definition package and one result per receipt. VaxDock opens with Update USB by default. Set `VAXDOCK_USB_PILOT=0` before launch to use the legacy Prepare Drive workflow. It suppresses automatic import and offers a read-only malware check for a single confirmed VAXDRIVE volume. The Dock registry persists explicit enrollment, lost and revoked states, and transition history in additive SQLite tables. Pilot checks require an active record for the Windows volume GUID. This identifier supports local pilot tracking and can change or be cloned. Trusted checkpoints, field identity proof, signing and key enrollment, issuing and archiving, and the workstation shortcut are still open.

### Operator workflow and trust boundaries

- **VaxDock → Update USB.** Confirm the registered volume, run mandatory malware checks, reconcile returned evidence, verify the local archive, then retire only the matching USB copies. Write and verify the approved encrypted definitions. Record signed clearance with a visit ID, expiry and assigned workstation. Request Windows ejection. Show **Safe to remove** only on confirmed success.
- **VaxAgent → Start Scan.** The desktop shortcut opens the signed local app. Verify the signed issue and the staged database, run the site-approved malware inspection and require a deliberate start. Save encrypted evidence and a signed receipt. Verify the written result before requesting ejection. Keep AutoRun and AutoPlay disabled throughout.
- **Failure.** Block the operation and identify the failed check. Distinguish a detection from an unavailable scanner or incomplete scan. Record the event, preserve evidence and require Dock review after tampering. A busy drive needs an eject retry. Never present an eject result as a malware verdict.
- **Offline sites.** Distribute signed revocation lists, release floors and scanner updates through approved channels. Define maximum ages and reject stale or missing required policy. Show each scanner's version, signature age, completion status and result. Protect the visit log against alteration and retain failed attempts. A disconnected host can only enforce revocations it has received.
- **Hardware.** Clearance authorizes VaxDrive operations. Require plant-managed execution controls on endpoints and separately qualify hardware-backed identity, physical locking and write protection. Keep a single assigned workstation per issue until independent replay checkpoints and cross-device contamination controls pass qualification.

### Proposed data-only layout

```text
identity/registration.cert
definitions/definitions.enc
verification/manifest.json
verification/manifest.sig
results/<scan-id>.vax
results/<scan-id>.receipt.json
results/<scan-id>.receipt.sig
```

Use the existing 32-hex-digit scan ID format. The Dock signs the exact manifest bytes and keeps an independent copy. Bind the registration identity, approved immutable file paths, lengths and SHA-256 hashes to the issue. Verify the exact permitted layout, including explicit rules for system metadata. Each workstation signs a new receipt over the encrypted result digest and issue digest. Preserve the original manifest. Reject unexpected files, path redirection, missing evidence and replayed receipts. Keep private keys off the USB. Hash verification and malware inspection each require their own recorded outcome.

### 1. Preserve the existing workflow (packages 0–1)

- Capture baseline results for the current CLI, engineering USB copy, Defender-only and Defender plus ClamAV configurations, NVD preview, signed definition checks, VAX1 import, triage and exports. Record existing failures before making changes.
- Introduce the pilot behind a default-off site setting. Route pilot media to **Update USB** before automatic import, token provisioning or any writes. In pilot mode, insertion only reports presence. Unknown, damaged or ambiguous media stay blocked. Keep legacy imports available through an explicit separate workflow.
- **Acceptance.** Run the baseline with the pilot disabled. With it enabled, confirm insertion alone causes no writes or imports. Exercise two attached drives and a drive swap. A failed pilot check must never fall through to legacy preparation.

### 2. Define enrollment and signed records (package 2)

- Store media registration, visit history and receipts in additive Dock tables. Preserve historical scans with unknown visit details. Back up and test restore before migration. Agree on the media identity proof with the hardware owner. Treat labels and serial numbers as inventory hints. Document cloning risk if hardware-backed identity is unavailable.
- Define a versioned issue manifest binding media ID, visit ID, issue sequence, validity window, approved database version, and each immutable file's relative path, length and SHA-256 hash. Sign the exact manifest bytes with a Dock issuance key. Store the original and digest in Dock. Provision public keys independently through plant IT. Keep issuance, definition publishing, database decryption and workstation signing keys separate.
- Define a separate signed receipt for each completed scan. Bind the workstation, visit, issue digest, scan ID, result paths, sizes and hashes, sequence and previous receipt digest. Keep the original issue manifest fixed. Specify trusted checkpoints for replay detection. An isolated workstation without a trusted latest checkpoint cannot detect every rollback to an earlier valid chain. Limit the first pilot to one workstation per issue until that risk is resolved.
- **Acceptance.** Use offline fixtures for valid, expired, revoked, replayed and unknown keys, replaced hash lists, altered results, removed receipts and interrupted writes. Document key provisioning, rotation, revocation and recovery before field use.

### 3. Implement Update USB (package 2)

1. Require explicit drive selection and registration verification. Bind the operation to the selected volume and cancel on removal or replacement. Run all required malware scanners before reading results or writing media. Show each engine's outcome and distinguish detections from unavailable or incomplete scans.
2. For returning media, complete phase 5 before reissue. For first issue require an approved empty layout. Stage a reviewed, publisher-signed, encrypted definition package and verify it after copying. Keep debug NVD candidates ineligible. Resolve offline decryption and publisher enrollment before enabling issue.
3. Check the exact allowed layout, including a documented policy for OS-created files. Reject unexpected content and links. Sign the verified inventory, read it back, and commit the visit. Record preparation, clearance and ejection separately. Show **Safe to remove** only after Windows confirms ejection. Offer an eject retry if the volume is busy.
4. On failure, show the reason, preserve recoverable data and withhold field clearance. Clearance governs VaxDrive actions. Physical locking requires qualified hardware or endpoint enforcement.

### 4. Verify at the workstation and record results (packages 2–3)

- Plant IT installs the signed checker, collector and **Run VaxDrive Scan** shortcut. Keep AutoRun and AutoPlay disabled on Dock and OT hosts. Block execution from removable media through the site's endpoint policy. No USB-supplied launcher is needed for this pilot.
- On a deliberate click, verify enrollment, issue signature, freshness, layout and any permitted receipts. Run the site-approved malware scan. Copy the database into protected local staging, verify the staged bytes against the manifest and validate the publisher signature before use. Recheck the selected volume before writing. Any failed or incomplete check blocks launch.
- Write encrypted results outside the immutable area. Flush, read back and hash the results, then publish the signed receipt last. Treat orphaned files as incomplete. Preserve cancellation and exit codes. Define protected staging cleanup after power loss.
- **Acceptance.** Test added, changed and missing files, a replaced manifest, a harmless antivirus test fixture, scanner timeout, stale signatures, volume removal, interrupted receipt creation and disk exhaustion. Confirm no automatic launch and no collector start after a failed check.

### 5. Archive, verify and retire returned results (packages 2–3)

- After the Dock malware gate passes, compare the returned manifest to the original issue record and verify the receipt and result hashes. Keep integrity failures flagged for review. Use the bounded importer and preserve evidence provenance.
- Commit the evidence and verify the archived bytes against each source digest by reading them back. Record cleanup eligibility per file. Only then remove matching, successfully archived copies from the same registered media. Preserve unverified, changed or rejected files. Journal cleanup so a retry resumes without duplicate import or loss of the original receipt.
- **Acceptance.** Interrupt each step, retry with a full disk, and test conflicting scan IDs, partial cleanup and failed archive verification. Confirm that pending evidence prevents reissue and that historical triage and exports still work.

### 6. Roll out and recover (package 6)

Run phases 3–5 together on disposable media in an isolated Windows lab before a single approved plant trial. Retain scanner versions, signature dates, issue and receipt digests, ejection outcomes and timing. Require plant IT approval of the supported Windows builds, scanner load and endpoint policies. If the pilot fails, suspend new issues, retain registration and visit records, reconcile outstanding media through the verified return path, and restore the previous application workflow for legacy media. Test rollback with an outstanding visit before rollout.

## Portable collector option for sites that require USB distribution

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
