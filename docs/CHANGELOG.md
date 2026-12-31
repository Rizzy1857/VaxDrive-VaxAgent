> Historical release claims below are unverified and superseded for operational use by the 2026-09-29 [security audit](SECURITY_AUDIT.md) and [remediation roadmap](ROADMAP.md). They are preserved as history, not acceptance evidence.

## 2026-09-29 — Scope reduction and remediation baseline

Reframed scope around retained evidence and remediation verification; documented 18 audit findings, entry points, staged implementation changes and release gates. Narrowed the compiled collector to operator-run local inventory; removed inactive CLI claims and corrected exit/root forwarding. Aligned .NET targets, CI and separate unsigned engineering bundles; retired service installation and replaced destructive USB preparation with verified non-destructive copy. Stopped tracking `.env` while preserving the local file. Windows execution, packet capture, signing, trust redesign and hardware qualification remain pending.

# Changelog

## 31 December 2026 — USB removal and scan completion

- Dock and Agent request normal Windows Plug and Play ejection of the selected removable device. The application checks the volume, disk, partition and USB parent and waits for Windows confirmation. Busy devices can be retried without repeating a signed action.
- Start Scan shows progress and keeps the final result visible until acknowledged. It distinguishes completed checks, incomplete checks and stopped scans. Exit code 3 means evidence was saved while ejection remains unconfirmed.
- Dock keeps visit status separate from ejection status. After archiving or retiring a result, the dashboard tells the operator to keep the drive connected for the next confirmation.
- Fixed a stale safe-removal message when a USB returned to the same Dock session. A new detection invalidates the previous confirmation, including when the drive reuses its letter.
- Added bounded local removal diagnostics, regression tests and [Windows verification notes](FIELD_QUALIFICATION.md). See [operator instructions](FieldOpsGuide.md) for the busy-drive procedure.

## 29 December 2026 — Dock findings and visit history

- Fixed device counts, severity filters and scan-history risk scores for mixed-case severities such as `High`. Existing rows are counted correctly without changing the stored evidence. Added five regression cases.
- Refreshed the selected USB's visit history after expired-visit reconciliation. Fixed the broken character in the scanner status message.
- Recorded the [two-machine Windows trial](FIELD_QUALIFICATION.md), including the damaged return, successful retry and unconfirmed automatic ejection.
- Removed `.env` from Git tracking while preserving the local file. Despite the earlier release note, the file was still tracked at `88e7020`. Historical values require private review.

## 28 December 2026 — USB visit and local Agent deployment

- Added 16-character visit codes and a Copy code action. Updated Agents continue accepting legacy 32-character codes.
- Fixed result publication on Windows extended volume paths and added a regression test.
- Added the local Start Scan command and an installer for a Start menu shortcut that checks the Agent signature and independently approved release digest.
- Verified a full physical USB checkout and return on one Windows lab machine. See [lab results and remaining gates](FIELD_QUALIFICATION.md).

## Unreleased — USB pilot and security hardening

- Added an opt-in **Update USB** pilot in VaxDock. Insertion reports drive presence. The operator confirms the selected volume before malware scanning.
- Added a local USB registry with explicit enrollment, asset labels, lost and revoked states, and transactional SQLite history. Pilot scans require an active registration before and after the scan. The Windows volume GUID identifies the local pilot record.
- Added ClamAV support alongside Defender. Managed scanner policy requires both engines and checks the ClamAV executable against an administrator-provisioned SHA-256 hash.
- Added shared verification for signed USB issue manifests, workstation receipts, and file hashes. Signed issuance, field identity, and the workstation shortcut remain in development.
- Fixed VaxAgent definition verification on .NET 10. Dock and Agent now read trusted publisher keys and a minimum accepted sequence from Windows machine policy. Dock preparation verifies the staged copy of the signed definition files.
- Removed fabricated applicability ranges from new NVD candidates. Candidates require review before publication.
- Added bounded historical NVD refresh, per-candidate source snapshots, offline rebuilding, vendor-specific product mapping, distinct version ranges and individual review for uncertain applicability.
- Added local CNA CVE JSON 5 import, retained source snapshots and review notes with provenance. Added a read-only proposed software assessment preview against receipt-verified encrypted inventories using the shared Agent matcher.
- Added official per-CVE record fetching and observed Siemens and Mitsubishi version-format suggestions. Definition schema 2 explicitly enables numeric V-prefixed matching on compatible Agents. Rebuilt all 355 saved NVD records and checked 117 generated boundaries across seven sampled CVEs.
- Stopped token creation during Dock import. Legacy token reads now enforce a 32-byte size and reject linked token paths. Evidence validation rejects null collection entries.
- Protected CSV exports against spreadsheet formulas, applied suppression expiry to active findings, and prevented older scans from overwriting newer device information.
- Restricted engineering USB preparation to manifest-listed files and the manifest. Undeclared files and linked entries block copying.
- Verified the VaxDock build and the USB registry migration, duplicate enrollment, restart persistence, revocation, and history using an isolated SQLite fixture. Physical USB and OT qualification remain pending.

### Earlier unreleased hardening


- Reduced the compiled collector to the local inventory profile and removed service, active network and experimental release surfaces.
- Added bounded VAX1 import validation, low-trust provenance and changed-content duplicate detection.
- Added a shared fail-closed definition-pack verifier with detached publisher signatures, validity and sequence checks.
- Changed NVD synchronization to create review candidates; removed fabricated fallback definitions and local HMAC publication claims.
- Added evidence schema 2 with retained inventory and explicit module outcomes.
- Isolated each collector mutation under one overall deadline; failed and timed-out collectors cannot change returned evidence.
- Pinned command collectors to Windows system executables with bounded output and cancellation process-tree cleanup.
- Made result publication collision-safe and atomic through a flushed same-directory temporary file.
- Aligned SDK, CI and engineering packaging contracts. Windows runtime verification and key provisioning remain pending.

All notable changes to this project will be documented in this file.

## [3.7.0] - 2026-06-15
### Fixed
- [Sprint D] SharpPcap DllNotFoundException caught, raw socket fallback
- [Sprint D] FirmwareCheck 4-field confidence score, UNKNOWN substitution
- [Sprint D] LegacyEncryptor RNG IV, PBKDF2 10k, key zeroize in finally

## [3.6.0] - 2026-06-15
### Fixed
- [Sprint C] netstat foreign address column replaces localized string match
- [Sprint C] schtasks RFC 4180 parser handles escaped quotes and commas
- [Sprint C] USB FILETIME via IRegistryReader, NET35 P/Invoke + NET8 native
- [Sprint C] InstalledSoftwareCheck queries both hives, ARM aware, deduped

## [3.4.0] - 2026-06-15
### Fixed
- [Sprint A] AES-CBC/HMAC-SHA256 fallback for .NET 3.5 (LegacyEncryptor.cs)
- [Sprint A] Crash logger writes HMAC-signed file when no console attached
- [Sprint A] LegacyDefinitionLoader hand-rolled JSON parser for .NET 3.5
- [Sprint A] SelfUpdateService stage-and-flag, swap handled by InstallService.ps1
- [Sprint A] AlertDispatcher UDP retry queue, flat file fallback after 3 fails
### Breaking Changes
- SelfUpdateService: updates now require service restart to apply

## [3.3.0] - 2026-06-15
### Added
- Enterprise-grade hardware token derivation supporting Kingston and IronKey [Phase 9]
- Robust NVD pagination engine for offline CVE mapping [Phase 9]
- Deep discovery network parsers for DNP3, CIP, and BACnet [Phase 9]
- Fully operational Operator Console TUI for live daemon monitoring [Phase 11]

### Security
- Integrated `libyara.NET` memory scanning for advanced persistent OT threats [Phase 9]
- Air-gap enforced AlertDispatcher emitting CEF to Syslog, EventLog, and HMAC flat files [Phase 11]
- Enforced zeroization of hardware token material upon USB ejection [Phase 9]
- Enforced HMAC-SHA256 verification on all update payloads and artifacts [Phase 10]

### Breaking Changes
- Replaced the plaintext `device.token` fallback system; hardware tokens are now mandatory [Phase 9]
- Dropped generic console output in favor of the Operator Console TUI [Phase 11]

### Known Limitations
- YARA engine currently restricted to Windows x64 only [Phase 9]
- BACnet MS/TP (serial) not supported; IP-only [Phase 9]
- No cloud/internet update path by design [Phase 10]
- PDF reports not supported, HTML only [Phase 11]

## [3.2.0] - Phase 11 (Reporting & Operator Console)
### Added
- **ReportExporter**: Generates fully offline, HMAC-signed HTML and JSON topology & vulnerability reports.
- **AlertDispatcher**: Emits SIEM-ready CEF logs to UDP Syslog, Windows Event Log, and daily rolling flat files.
- **OperatorConsole**: Replaced the static background daemon wait with a live, 5s-tick TUI displaying YARA hits, NVD syncs, and network topology mapping.

## [3.1.0] - Phase 10 (Production Packager & Updater)
### Added
- **AgentCli**: Added fully functional CLI harness wrapping the `AgentBootstrap` with flags for `--scan`, `--sync-nvd`, `--topology-export`, and `--daemon`.
- **PackagePayload.ps1**: Developed a silent PowerShell deployment packager that strips PDBs, structures native DLLs, and generates an HMAC-signed `manifest.json`.
- **SelfUpdateService**: Enabled the VaxAgent to securely update itself from the USB root, verifying manifest HMACS and all file SHA-256 hashes before replacing binaries.

## [3.0.0] - Phase 9 (Enterprise Edition Core)
### Added
- **Hardware Token Integration (Fixes OPEN-1)**: Replaced deterministic `/boot/device.token` stub with PKCS#11/CNG integration for Kingston and IronKey hardware security modules. Tokens are pinned, copied to `SecureString`, and instantly zeroized.
- **OT Protocol Parsers**: Extended the passive sweeper with deep-packet decoding for DNP3, EtherNet/IP (CIP), and BACnet/IP.
- **YARA Engine Integration**: Integrated `libyara.NET` memory scanning (`ProcessMemoryReader`) capable of iterating Win32 process memory in safe 4MB chunks to search for Industroyer2, Triton, and Stuxnet payloads.
- **NVD Pagination Engine**: Rebuilt the NVD Sync pipeline into a fully paginated, token-bucket rate-limited, exponentially backoff-capable offline caching engine using SQLite WAL mode.

## [2.0.0] - 2026-06-12
### Added
- `build_release.ps1` orchestrating the dual-target standalone `.NET` build, `SignTool.exe` code signing, and USB package staging.
- Formalized `.env.example` to harden the cryptographic pipeline and eliminate hardcoded keys.
- **Milestone Reached**: Project is Production Hardened and ready for physical deployment!

## [1.4.0] - 2026-06-12
### Added
- I2C OLED support (`Tiny4kOLED`) integrated into the ATtiny85 hardware payload for visual deployment status.
- `ONBOARDING.md` and `SETUP.md` added for developer documentation.

## [1.3.0] - 2026-06-12
### Added
- `ExportService.cs` generating robust CSV extracts directly from SQLite via backend logic to bypass UI abstraction.
- Refactored `DeviceRepository.cs` Cadence computation to a native `datetime` SQL query.

## [1.2.0] - 2026-06-12
### Added
- `VaxLauncher.ino` Digispark hardware script to deliver payload via emulated keyboard to bypass disabled AutoRun.
- `launcher.bat` and `.vaxdrive` marker file implementing a dynamic `cmd` loop to reliably execute payloads regardless of assigned drive letter.

## [1.1.0] - 2026-06-12
### Added
- `PassiveArpListener.cs` utilizing `SharpPcap` to identify active PLCs via ARP sweeps seamlessly across `.NET 8` boundaries.
- `S7Scanner.cs` (Port 102) and `ModbusScanner.cs` (Port 502) enabling handcrafted OT interrogations without utilizing disruptive write PDUs.
- Integrated `AuditLogger.cs` enforcing strict TCP footprint tracking within `/logs`.

## [1.0.0] - 2026-06-12
### Added
- First Shippable milestone achieved! Windows-only Core completely stable.

## [0.9.0] - 2026-06-12
### Added
- `DefinitionsPackVersion` to `Findings` schema to firmly anchor findings to specific packs.
- `DefinitionLoader.cs` with strict validation to prevent orphaned Remediation IDs.
- `FindingsStateManager.cs` for robust SQLite state transitions (`MarkResolved`, `Escalate`).
- `RemediationCardView.xaml` providing operator-friendly vulnerability guidance.

## [0.8.0] - 2026-06-12
### Added
- `Dashboard.xaml` integrating severity summaries (`CriticalCount`, `HighCount`) computed directly in SQL.
- `DeviceDetail.xaml` outlining specific device findings.
- `App.xaml` service layer bootstrapping.
- `Dispatcher.InvokeAsync` implemented to safely synchronize background ingest tasks to the UI thread.

## [0.7.0] - 2026-06-12
### Added
- Embedded `SchemaV1.sql` for VaxDock with WAL journal mode enforcement.
- `ScanRepository.cs` enforcing `BEGIN/COMMIT` transactional ingest and conflict resolution on `ScanId`.
- `IngestPipeline.cs` strict state machine (`Detected → HMACVerified → Decrypted → Parsed → Inserted`).
- `DriveDetector.cs` background polling for the `VAXDRIVE` volume.

## [0.6.0] - 2026-06-12
### Added
- `Program.cs` entry point to sequentially run all checks with a hard 90s budget.
- Binary self-hash verification on launch (aborts on mismatch).
- Stable hardware-id hash for device fingerprint generation.
- ScanOrchestrator collects results, builds `ScanResult`, and writes the final `.vax` payload.
- Single-file self-contained publish configuration for `net8.0`.

## [0.5.0] - 2026-06-12
### Added
- `VaxFileWriter.cs` safely writes the `SCAN_[HASH]_[TIMESTAMP].vax` file to `/results`.
- `DefinitionLoader.cs` securely loads and validates the HMAC signature on the definitions pack.
- `CveMatchCheck.cs` cross-references OS and installed software against the definitions pack.
- Definitions pack mapping (`CVE` → `REM-XXX-NNN`) enforced.

## [0.4.0] - 2026-06-12
### Added
- `HardwareTokenKeyProvider` stub for development key material derivation.
- `KeyDerivation.cs` using HKDF-SHA256 to derive distinct AES and HMAC keys.
- `VaxEncryptor.cs` applying AES-256-GCM encryption (12-byte nonce, 16-byte tag).
- Canonical `.vax` layout enforcing a 32-byte HMAC-SHA256 signature over all preceding bytes.

## [0.3.0] - 2026-06-11
### Added
- `UsbHistoryCheck.cs` enumerates `USBSTOR` registry keys and flags unknown VIDs.
- `ScheduledTasksCheck.cs` parses `schtasks` execution output.
- `FirmwareCheck.cs` extracts baseline WMI `Win32_BIOS` strings.
- `RogueProcessCheck.cs` flags known-bad process IOCs.

## [0.2.0] - 2026-06-11
### Added
- `OsCheck.cs` utilizing WMI `Win32_OperatingSystem`.
- `InstalledSoftwareCheck.cs` enumerating `HKLM Uninstall` keys with normalized matching.
- `ServicesCheck.cs` inspecting running services via WMI.
- `OpenPortsCheck.cs` capturing `netstat -ano` output via `Process.Start`.
- Strict try/catch/finally wrappers around all checks to guarantee partial output on failure.

## [0.1.0] - 2026-06-10
### Added
- Monorepo initialized (`VaxDrive.sln`).
- Dual-target project files for `VaxAgent` (`net8.0` and `net35`).
- Shared Data `Models` established (`ScanResult`, `Finding`, `Device`, `PlcNeighbor`).
- `ICheck` interface defined for all scanning modules.
- CI pipeline skeleton and build targets matrix.
