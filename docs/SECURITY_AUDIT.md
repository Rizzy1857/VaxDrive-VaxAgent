# Security and implementation audit

**Date:** 2026-09-29. **Source baseline:** `6bfcdeb0fb6e1b0c2fd1cd447b467689b77cd2fa` plus the inspected working tree. **Disposition:** not ready for production deployment. Findings preserve the audited baseline; the remediation-status section records later source changes that still require runtime verification.

## Method and limits

Reviewed repository Markdown, relevant report source sections, project/CI configuration, both application startup paths, collectors, cryptography, import, repositories, exports, network clients, native wrappers, deployment scripts and existing tests. Traced production callers to distinguish wired behavior from dormant scaffolding. Inspected only presence/nonemptiness of `.env` fields; no values are reproduced here. No executable payloads, device formatting, live probes, or installers were run.

The review host is macOS and `dotnet` is unavailable. Builds, Windows tests, runtime exploitation, hardware validation, package vulnerability resolution, signing verification and performance measurements were **not performed**. This is a source review, not a penetration-test certificate or proof that all vulnerabilities have been found. The existing PDF/DOCX reports were not rendered or revised; inspected LaTeX sections repeat superseded claims. Untracked report artifacts are preserved.

## Remediation status after the audited baseline

The detailed findings below describe the audited baseline and retain their original evidence. Subsequent unverified remediation has narrowed the compiled collector: the CLI no longer constructs bootstrap for help/version, only exposes local scan/help/version, forwards the scan root and exit code, and omits the active PLC check. Network, daemon/update, memory-scan, alert/report, vendor-token stub and agent-side Dock/NVD sources are excluded by the collector project. Packaging now creates separate unsigned engineering bundles without `.env` or placeholder native files; service installation fails closed; media preparation is non-destructive. `.env` is ignored and removed from the current index while the local file is preserved.

The VAX1 importer now applies traversal, entry, depth, file, plaintext, collection and elapsed-time limits before persistence; rejects missing required fields and implausible timestamps; records source hash, filename, schema and `legacy-self-keyed-vax1` provenance; and distinguishes an idempotent duplicate from a changed payload reusing a scan ID. This is source-level partial remediation for A03 and A08, not a new issuer trust model.

Definition consumers now share a bounded detached-signature reader using ECDSA P-256/SHA-256, publisher key ID, sequence and validity policy. Direct UI deserialization is removed. NVD results remain untrusted candidates and the fabricated fallback/HMAC publication path is removed. The application trust store is empty pending a real publisher-key ceremony, so a production pack cannot yet be accepted. This partially remediates A02 and A07 without claiming operational definition distribution.

Evidence schema 2 now retains software, service and scheduled-task observations plus explicit module outcomes. The orchestrator uses one monotonic deadline and isolated snapshots; failed and timed-out checks are not merged. The two subprocess collectors resolve executables below the Windows system directory, bound both output streams and kill the process tree on cancellation. Result files use same-directory temporary creation, disk flush and atomic final rename. These are source-level partial remediations for A06, A09, A12 and A13; WMI calls still lack a containing worker process, and Windows child-process/media-failure tests have not run.

These changes partially address A02, A03, A05–A09, A12, A13, A15, A17 and A18. They have passed static diff, shell-syntax, JSON and project-XML checks only. Windows build/test/package, packet capture, adversarial runtime tests, history secret review/rotation and packaged artifact inspection remain required, so none of those findings is closed. A01, A04, A10, A11, A14 and A16 remain substantively unchanged.

Severity is qualitative: **High** can compromise trust, expose sensitive evidence, cause unauthorized execution/writes, or invalidate safety-critical decisions; **Medium** materially harms availability or assessment accuracy. Priority P0 blocks release, P1 precedes a pilot, P2 precedes expanding scope. Conditional findings state their required access; dormant code is not presented as a currently reachable exploit.

## Entry points and trust boundaries

| Surface | Inputs / privilege boundary | Reachability and review result |
|---|---|---|
| Agent CLI and launcher | Arguments, environment, executable location, working directory, OS privileges | `AgentCli.Main` constructs bootstrap before dispatch; launcher sets MOCK; A01, A12, A13 |
| Local collectors | WMI, registry, process names, command output from potentially compromised host | Normal scan; untrusted observations and availability risks; A06, A09, A12 |
| Definitions and remediation cards | USB JSON and AppData cache | Baseline had no publisher verification; the working tree now rejects packs unless the shared publisher policy accepts them; A02, A07 |
| Drive detection and result import | Volume label, token file, recursive directories, `.vax` bytes | Automatic Dock startup poll; A01, A03 |
| Network observations | ARP packets and S7/Modbus responses | Normal scan when capture yields IPs; A05 |
| Intelligence sync | HTTPS response, UI API key, environment API key | Dashboard calls `NvdSyncService`; pagination engine is separate scaffolding; A07, A16 |
| Local storage and settings | SQLite, schema, settings JSON, analyst edits | UI and background imports share connection; A08, A10 |
| Export and logging | Imported strings, output paths, error details | CSV wired to UI; HTML/alerts are dormant helpers; A04, A11 |
| Updates | Manifest, file paths, staging directory, ready flag | Updater has no production caller; installer independently consumes staging; A14 |
| Packaging, media preparation, installation | Developer `.env`, build outputs, drive/disk selection, templates | Explicit script invocation, often administrator; A13–A15 |
| Native/experimental modules | PCAP dependencies, process handles, YARA overlap setting, parser frames | PCAP wired; memory wrapper/parsers not integrated threat detection; A17 |
| CI/dependencies | NuGet packages, actions, native payloads, release artifacts | Configured build/test/security jobs; insufficient release proof; A15, A17 |

No HTTP server or application login boundary was found. The absence of a listening service does not remove file, media, process-launch, outbound-network or supply-chain entry points.

## Findings and required verification

### A01 — High / P0: result keys and issuer trust are controlled by media

**Evidence:** [HardwareTokenProvider.GetTokenBytes](../VaxAgent/Crypto/HardwareTokenProvider.cs), [DriveDetector.PollDrivesAsync](../VaxDock/Services/DriveDetector.cs), [Program.Main](../VaxAgent/Program.cs), [HardwareTokenProviders](../VaxAgent/Crypto/HardwareToken/HardwareTokenProviders.cs).

The scan and import paths read `boot/device.token`, creating it if absent. Dock accepts the token from any volume labeled VAXDRIVE, with no independent enrollment. Someone controlling such media can supply a token and validly authenticated fabricated results; a host able to read an existing token can decrypt or forge that drive's results. Kingston/IronKey providers throw unavailable errors; MOCK returns zero bytes and the launcher selects it. Bootstrap's derived database key is separate from the actual result-key path.

**Change/check:** choose the trust model in PRODUCT_DIRECTION; remove implicit enrollment/provisioning at import, keep production mocks out of artifacts, validate key identifiers and revocation. Reject an attacker-created drive despite valid self-consistent tags. Test lost/rotated keys and demonstrate that a collector cannot decrypt previous results under the new design.

### A02 — High / P0: definition authentication is bypassed

**Evidence:** [Agent DefinitionLoader.Load](../VaxAgent/Definitions/DefinitionLoader.cs), [Dock DefinitionLoader.LoadAndValidate](../VaxDock/Services/DefinitionLoader.cs), [DeviceDetail remediation lookup](../VaxDock/Views/DeviceDetail.xaml.cs).

At the audited baseline, the agent deserialized JSON without verifying `Signature`; Dock checked card references, not authenticity; the UI also directly deserialized cached packs. A writer to these paths could remove detections or supply misleading remediation. The sync path only optionally signed. See the remediation-status section for the later fail-closed shared reader; it is not operational until a publisher key is provisioned and runtime-tested.

**Change/check:** one versioned, bounded, publisher-authenticated pack reader across all consumers; sign exact payload bytes with metadata, key ID, sequence and validity policy. Reject tampered, unsigned, wrong-key, oversized and rolled-back packs. Invalid definitions may permit inventory only, with explicit unavailable assessment status.

### A03 — High / P0: automatic import has no resource or schema policy

**Evidence:** [IngestPipeline.RunAsync](../VaxDock/Services/IngestPipeline.cs), [ScanResult defaults](../Models/ScanResult.cs), [QuarantineService](../VaxDock/Services/QuarantineService.cs).

At the audited baseline, recursive `GetFiles` materialized all names and `ReadAllBytesAsync` allocated the entire file before authentication. A hostile labeled drive needed no valid key to exhaust memory or enumeration time. After authentication only ScanId was checked; an omitted ScanId received a generated default. Empty device IDs, invented timestamps, enums and excessive collections were not rejected. “Quarantine” inserted a filename/reason row and did not isolate bytes or identify content by hash. The working tree now adds bounds and source hashes, but safe retained-byte quarantine and runtime removal/race tests remain open.

**Change/check:** cap bytes, file count, depth, record counts and elapsed import time before allocation; reject reparse-point traversal; use cancellable bounded iteration and schema-required fields without misleading defaults. Validate device association and time plausibility. Record content hash, source and reason; require explicit safe evidence retention. Exercise huge/sparse files, deep trees, invalid lengths, omitted/null fields, duplicate IDs with changed content, removal mid-read and malformed authenticated JSON.

### A04 — High / P1: exported data can become spreadsheet formulas or HTML

**Evidence:** [ExportService](../VaxDock/Services/ExportService.cs), [ReportExporter.GenerateHtml](../VaxAgent/Reporting/ReportExporter.cs).

CSV escapes only Component for CSV syntax; no column neutralizes spreadsheet formulas. Attacker-controlled imported strings can become formulas when opened, depending on viewer behavior. HTML interpolates strings without encoding; that helper has no production caller found, so script execution requires its use and opening the resulting report.

**Change/check:** escape every CSV cell and neutralize formula-leading input according to tested target viewers, including leading whitespace/control characters. HTML-encode every data value; avoid executable content. Test formula, quote, comma, CR/LF and HTML payloads in every field. If removing the dormant exporter, verify its removal rather than hardening an unused feature.

### A05 — High / P0: baseline scanning actively contacts discovered OT addresses

**Evidence:** [Program check list](../VaxAgent/Program.cs), [PlcBannerCheck.Run](../VaxAgent/Checks/PlcBannerCheck.cs), [PassiveArpListener](../VaxAgent/Network/PassiveArpListener.cs), [S7Scanner](../VaxAgent/Network/S7Scanner.cs), [ModbusScanner](../VaxAgent/Network/ModbusScanner.cs).

ARP-observed private addresses trigger TCP connections to ports 102/502 and protocol requests without a target authorization list. Forged local ARP traffic can influence the targets; private addressing is not authorization. “Read-only” requests still generate traffic and processing load. Scanner loops do not honor cancellation, and response parsing extracts printable bytes rather than validating complete protocol frames.

**Change/check:** remove network probes from the baseline profile. If retained separately, require exact approved targets/interfaces, budgets and cancellation, validate framing/length/transaction IDs, handle fragmented TCP responses, and qualify on lab devices. Packet capture must show zero agent-originated network traffic for baseline collection; opt-in tests must show only approved destinations and request types.

### A06 — High / P0: deadline does not stop work or guarantee stable evidence

**Evidence:** [ScanOrchestrator.RunAll](../VaxAgent/ScanOrchestrator.cs), [OpenPortsCheck.Run](../VaxAgent/Checks/OpenPortsCheck.cs), [ScheduledTasksCheck.Run](../VaxAgent/Checks/ScheduledTasksCheck.cs).

At the audited baseline, the 90-second budget restarted per check. Timed-out background threads continued and could modify shared lists/dictionaries while later checks or serialization ran. Process reads and waits did not use the supplied cancellation token. Missing definitions returned success in CVE matching, so “100%” could mean no vulnerability assessment occurred. The working tree now isolates mutations and reports explicit outcomes, but a timed-out non-cancellable WMI thread may live until process exit.

**Change/check:** global monotonic deadline, isolated per-check results, bounded process I/O, and worker-process containment for operations that cannot be cancelled. Merge results only before sealing an immutable snapshot. Test a deliberately hung collector and prove no post-return mutation, surviving child process or continued probe; distinguish skipped/unavailable from successful zero findings.

### A07 — High / P0: CVE conclusions are not grounded in applicability evidence

**Evidence:** [NvdSyncService.SyncDefinitionsAsync](../VaxDock/Services/NvdSyncService.cs), [CveMatchCheck](../VaxAgent/Checks/CveMatchCheck.cs), [OsCheck](../VaxAgent/Checks/OsCheck.cs).

Sync uses one page of keyword results and assigns `0.0`–`9.9` ranges instead of CVE applicability; specific CVEs receive “Target Software”. A no-results branch fabricates `CVE-2023-FALLBACK`. Matching uses software-name heuristics and drops fourth version components/prerelease semantics. `missing_patch` is unimplemented and OS PatchLevel is version/service-pack text, not installed KB evidence. These create false positives and false negatives without an attacker.

**Change/check:** remove fabricated rules; separate downloaded intelligence from reviewed mappings. Preserve vendor/product identities, configuration logic and inclusive/exclusive version bounds, with vendor-specific version handling. Unknown evidence must remain unknown. Validate with affected/unaffected fixtures, fourth-component differences, prereleases, missing patches and supersedence, unsupported version strings, missing metrics, rejected CVEs and partial syncs. NVD applicability includes CPE criteria and version ranges; consult [NVD CPE documentation](https://nvd.nist.gov/developers/products).

### A08 — High / P1: claimed database encryption is absent on the main data path

**Evidence:** [DatabaseBootstrap.Initialize](../VaxDock/Data/DatabaseBootstrap.cs), [CveRepository.CreateConnection](../VaxDock/Data/CveRepository.cs), [VaxDock project](../VaxDock/VaxDock.csproj).

Main scan storage uses ordinary SQLite without a key. A separate repository issues `PRAGMA key`, but the referenced standard provider is not proof of encryption. Anyone with file access may obtain decrypted inventory; backups and exports also require protection. Microsoft documents that encryption requires a different SQLite native implementation: [SQLite encryption](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/encryption).

**Change/check:** choose and document a storage threat model: protected workstation storage/ACLs and retention, plus an explicitly qualified encrypted provider if application-level encryption is required. Test DB, WAL, backups and recovery; a wrong/no-key read must fail when encryption is claimed. Do not conflate a successful PRAGMA with cryptographic evidence.

### A09 — Medium / P1: collected evidence is discarded

**Evidence:** [ScanContext](../VaxAgent/ScanContext.cs), [ScanResult](../Models/ScanResult.cs), [VaxFileWriter](../VaxAgent/Output/VaxFileWriter.cs).

At the audited baseline, installed software, services and scheduled tasks remained in ScanContext and were not serialized with ScanResult. Dock could not independently repeat those assessments or compare inventories. The working tree now serializes those observations in schema 2 and leaves definition identity empty unless a validated pack loaded; offline reassessment and durable normalized storage are still open.

**Change/check:** version the evidence schema; retain bounded observations and source/outcome metadata. Round-trip representative inventories and reassess the same snapshot against two intelligence versions while preserving both results.

### A10 — Medium / P1: risk and remediation state can mislead

**Evidence:** [DeviceRepository.GetDeviceSummaries](../VaxDock/Data/DeviceRepository.cs), [FindingRepository.SuppressFinding](../VaxDock/Data/FindingRepository.cs), [FindingsStateManager.Verify](../VaxDock/Data/FindingsStateManager.cs), [ScanRepository](../VaxDock/Data/ScanRepository.cs).

Summary queries count historical findings across scans, compare case-sensitive uppercase severity strings, and exclude Suppressed rows without evaluating IgnoredUntil. Expired exceptions remain hidden from counts. “Verified” is a status edit without new scan evidence. Out-of-order imports overwrite LastSeen with an older timestamp. Remediation cards are selected from the latest cache rather than necessarily the assessment's pack.

**Change/check:** stable finding identity plus immutable observations, normalized enums, expiry evaluated at query time, monotonic LastSeen and pack-bound remediation. Verify against a later complete observation and reviewer decision. Test repeated/out-of-order scans, case variants, expiry boundaries, recurrence and unavailable collectors.

### A11 — Medium / P1: shared database connection and broad error suppression

**Evidence:** [DatabaseBootstrap](../VaxDock/Data/DatabaseBootstrap.cs), [DriveDetector](../VaxDock/Services/DriveDetector.cs), [Dashboard](../VaxDock/Views/Dashboard.xaml.cs).

UI queries and background ingestion share one static connection; WAL does not make that object thread-safe. Broad migration catches hide failures other than duplicate columns. Polling records a drive as detected before successful import, reducing retries until reinserted. Many logs drop errors silently. Microsoft explicitly disallows concurrent use of these connection objects: [database concurrency guidance](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/database-errors).

**Change/check:** operation-scoped connections, bounded serialized writes, explicit transactional schema versions and actionable failure status; supervised polling with retry state. Stress import plus UI/export, migration failure, disk full and media removal without partial commits or silent task death.

### A12 — High / P1: subprocess executable search is not pinned

**Evidence:** [OpenPortsCheck](../VaxAgent/Checks/OpenPortsCheck.cs), [ScheduledTasksCheck](../VaxAgent/Checks/ScheduledTasksCheck.cs).

At the audited baseline, bare `netstat.exe` and `schtasks.exe` names relied on executable search behavior. A writer to a searched directory might substitute a program running under the scanner's privileges; exact exploitability requires Windows launch-context testing. The working tree now resolves both below `Environment.SystemDirectory`, fixes the working directory, bounds stdout/stderr and kills the process tree on cancellation. Windows lookalike and cancellation tests remain required.

**Change/check:** use trusted Windows system paths or supported managed/native APIs; constrain inherited environment and working directory. Test benign lookalike executables in application/current/PATH directories and ensure none run. Add output-size and time limits.

### A13 — Medium / P1: launch, exit and output-root contracts disagree

**Evidence:** [AgentCli](../VaxAgent/Cli/AgentCli.cs), [Program.GetDrivePath](../VaxAgent/Program.cs), [VaxFileWriter](../VaxAgent/Output/VaxFileWriter.cs), [AuditLogger](../VaxAgent/Logging/AuditLogger.cs), [Hardware launcher](../Hardware/launcher.bat).

At the audited baseline, CLI dropped scan arguments and returned zero after Program caught an error and set Environment.ExitCode. Bootstrap ran even for version commands. Root selection used executable location rather than validated media identity; the writer used a string-prefix containment test and final result writes were not atomic. The working tree corrects CLI propagation, separator-aware containment, collision handling and atomic result publication. Media identity, link policy and packaged Windows failure tests remain open.

**Change/check:** one validated root/layout service, separator-aware canonical containment and reparse policy, random temporary file then atomic finalization, explicit exit statuses. Test packaged invocation from different directories, read-only media, collisions, partial writes and root removal. Version/help must work without tokens or side effects.

### A14 — High / P0 if retained: updater and installer do not establish trusted activation

**Evidence:** [SelfUpdateService](../VaxAgent/Services/SelfUpdateService.cs), [InstallService.ps1](../build/InstallService.ps1).

Updater is not wired into production startup. Its integrity method skips when the key is absent and logs success without checking binary hashes. Manifest filenames flow into source and destination Path.Combine without containment checks. Exploiting arbitrary paths requires a valid signed file list or its shared signing key; concurrent source modification can replace bytes between hash verification and copy. Version/rollback checks are absent. The installer accepts a ready flag and staged directory without re-verification, promotes a folder while registering an executable at a different root, and persists template-selected machine environment variables.

**Change/check:** remove target-side update/service paths from the portable release. If retained in a separate product, use publisher signatures, closed manifests, canonical paths, protected staging, post-copy verification, anti-rollback and recoverable activation. Test traversal/rooted/UNC paths, alternate streams, links, extra files, changed-after-hash files, forged flags and interruption at every promotion step.

### A15 — High / P0: preparation and release tooling can destroy data or certify incomplete payloads

**Evidence:** [PrepareUsb.ps1](../build/PrepareUsb.ps1), [PackagePayload.ps1](../build/PackagePayload.ps1), [build release scripts](../scripts/build_release.ps1), [CI](../.github/workflows/build.yml).

Preparation clears disk read-only state and machine USB write-protection policy, then runs diskpart clean. It checks boot/system disks but does not positively verify removable media identity or disk-number/letter agreement; payload preflight occurs after wiping. Manifest hashes are checked without its HMAC. Packaging can continue with absent inputs and writes a dummy YARA DLL. Code signing is commented out. Shell release and CI request net8.0/net35 although projects target net8.0-windows; package source paths also disagree.

**Change/check:** one clean build/package pipeline, fail on native command errors/missing or unexpected files, no mock binaries, independently verified signatures and SBOM. Replace preparation with non-destructive copy by default; destructive provisioning must require an explicit disk-identity confirmation and never change machine security policy. Test selection logic on mocks and disposable virtual disks only. Prove an incomplete build cannot emit BUILD OK/USB READY.

### A16 — Medium / P1: duplicate sync implementations weaken freshness and resource control

**Evidence:** [NvdSyncService](../VaxDock/Services/NvdSyncService.cs), [NvdPaginationEngine](../VaxDock/Services/Nvd/NvdPaginationEngine.cs), [CveRepository](../VaxDock/Data/CveRepository.cs).

Dashboard uses the keyword service, not the paginated engine. The latter adds a certificate Subject substring test for `api.nvd.nist.gov` while requesting `services.nvd.nist.gov`, potentially rejecting legitimate TLS; it still checks policy errors, so this is not a demonstrated TLS bypass. Per-record database connections, full response buffering and offset checkpoints need consolidation and bounded handling. A severity-score change alone is not proof of exploitation.

**Change/check:** one Dock-owned client with standard TLS validation, bounded responses, cancellation, pagination, retry/rate control on every attempt, atomic page/checkpoint commits and incremental modification windows with overlap/deduplication. Test changed/rejected records, interrupted pages, rate limiting and stale/partial results; only publish a complete validated snapshot.

### A17 — Medium / P1: scaffolding tests and dependency assumptions do not prove capabilities

**Evidence:** [CipParser](../VaxAgent/Network/Protocols/CipParser.cs), [Dnp3Parser](../VaxAgent/Network/Protocols/Dnp3Parser.cs), [ParserFuzzTests](../Tests/VaxAgent.Tests/Fuzz/ParserFuzzTests.cs), [SmokeTest](../Tests/VaxAgent.Tests/E2E/SmokeTest.cs), [AgentBootstrap](../VaxAgent/Startup/AgentBootstrap.cs).

Parsers always return null; fuzz fixtures asserting null cannot prove parsing. BACnet is a test-only mock. The “E2E” suite does not exercise packaged scan→import→review. Memory tests may swallow platform-access failures. Daemon capture startup is a log stub and no integrated YARA engine was found. No resolved dependency advisory scan was run here; pinned versions are not proof of vulnerability or safety.

**Change/check:** remove unsupported product surfaces and tests that merely confirm placeholders. Add positive protocol fixtures only if the feature survives scope review, real packaged end-to-end tests and explicit platform skips. Generate an SBOM and run current transitive NuGet/native/action advisory and secret scans on a clean Windows build.

### A18 — High / P0 pending credential classification: nonempty key fields are tracked

**Evidence:** `git ls-files .env` includes `.env`; local inspection found nonempty MASTER_KEY, HMAC_KEY and BUILD_KEY fields. Values and validity were deliberately not reproduced or tested. These might be development placeholders; production use is not established.

**Change/check:** classify privately, rotate/revoke any used values and invalidate affected artifacts, stop tracking secret-bearing configuration, keep empty examples and scan full history/artifacts with redaction. Removing the current file alone does not revoke exposure. Coordinate any history rewrite with maintainers; preserve unrelated local configuration. Do not distribute shared publisher-signing secrets to endpoints.

## Useful existing controls

The modern result path uses random AES-GCM nonces, verifies HMAC before decryption, and compares HMAC in constant time. Scan import uses a transaction and most application SQL binds parameters. These controls are worth preserving and testing; they do not repair untrusted key enrollment, schema validation, plaintext storage or inaccurate applicability rules. No general SQL-injection claim is made from interpolated PRAGMA syntax alone.

## Closure policy

Every finding needs a linked change, adversarial regression test, supported-platform evidence and residual-risk note. Removal is a valid fix only after callers, CLI/UI affordances, packages, scripts, tests and documentation are reconciled. Retest the full entry-point inventory after architectural changes. A new production claim requires the [HardeningChecklist](HardeningChecklist.md), not a revised version badge.
