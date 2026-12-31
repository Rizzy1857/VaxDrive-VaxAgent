# VaxDrive delivery plan

**31 December 2026 update.** The employee sees the scan outcome until dismissal. Dock and Agent now distinguish committed work from Windows removal confirmation. Windows VMs exercised normal and busy removal at checkout, after scanning and at final closure. A separate physical USB test confirmed refusal while busy and safe removal after release. See the [lab results](FIELD_QUALIFICATION.md) and [USB security roadmap](ROADMAP.md#usb-security-priorities-from-the-december-meeting). Two-PC physical qualification, physical locking, fresh return authentication and cloud delivery remain open.

The original plan dates from 14 December 2026. The earlier Mac test results below describe commit `e1ae842`.

**First deliverable:** demonstrate one employee checking out a simulated USB, returning it offline, authenticating again and retrieving a verified assessment. Repeat with a failed import and prove that the original evidence survives. Use synthetic data and test keys only.

This plan covers the feature inventory discussed on 14 December. The [engineering roadmap](ROADMAP.md) owns technical packages 0–6 and audit dependencies. [ADR-001](ADR-001-TRUST-AND-MIGRATION.md) governs key separation and migration. The [security audit](SECURITY_AUDIT.md) and [release checklist](HardeningChecklist.md) remain release gates. A simulation can demonstrate workflow behavior only.

## Current delivery status

| Workflow | Behavior as of 31 December 2026 |
|---|---|
| Dock access | Release requires configured Windows role policy. The operator confirms the account before the database opens. Dock records managed sign-ins and session closures locally. |
| Vulnerability rules | Dock supports NVD candidate review, product filtering and suggestions. An authorized publisher reviews applicability and vendor references, signs the selected rules, and can export an encrypted USB definition package. |
| USB preparation | Dock can provision the registration certificate and verify the encrypted definition inventory. Update USB explicitly reports whether it only screened the drive or also verified the package. A successful check on a drive with no open visit leaves it unissued. |
| Evidence return | For a reserved visit, Dock verifies signed receipts against returned results, stores the encrypted archive, records cleanup and reconciles closure. The audit outbox stores events locally. |
| Scan completion | Start Scan reports the check count, evidence verification and removal outcome. Busy media offer an ejection-only retry. A saved scan with unconfirmed removal returns exit code 3. |
| Field qualification | A physical drive completed a visit on one PC. Separate Windows VMs exercised the shortcut, a standard account, expiry, damaged evidence, repeated signed returns and busy removal. The end-to-end trial on two physical PCs remains open. |

The Windows Release suite passed 78 Agent and 160 Dock tests. See the [31 December verification](FIELD_QUALIFICATION.md#31-december-2026-usb-removal-and-scan-completion).

### Earlier Mac baseline

On 15 December the Release solution compiled on arm64 macOS with .NET SDK 10.0.405, 41 warnings and zero errors. Agent help and version ran successfully and all 43 Agent tests passed. The normal Dock test host and dashboard require Windows Desktop. A diagnostic copy of the Dock tests using the Mac runtime passed 70 of 73 tests. Two USB tests required Windows kernel APIs and one review workflow test required COM. These results cover the checkout above. Run the standard suite on Windows for acceptance.

## Original planning baseline and ownership

The table and milestone checklists below preserve the original scope and sequencing. Use the [latest Windows qualification notes](FIELD_QUALIFICATION.md) for tested behavior and open gates.

| Inventory | Existing capability to preserve and retest | Work remaining | Milestone |
|---|---|---|---|
| A01–A24 · Users | Dock currently starts detection without sign-in | Identity, profiles, roles, recovery, offline sessions and return authentication | M2 |
| B01–B24 · Media | Detection, pilot enrollment, Active/Lost/Revoked and local history | Enforced admission, assignment, quarantine, limits and physical identity | M3, M9 |
| C01–C26 · Update USB | Pilot checks one active volume. Default mode separately screens and imports | Integrate return, cleanup, update, issuance and ejection | M4–M6 |
| D01–D19 · Malware | Defender, optional managed ClamAV, media change checks | Health, freshness, incident handling, host controls | M3, M9 |
| E01–E21 · Integrity | Unsigned engineering manifest and shared signed record verifiers | Production signing, staging, field checks, receipts and replay protection | M1, M5, M6 |
| F01–F27 · Agent | Nine local checks, deadline, module outcomes and atomic output | Trusted launch, visit checks, assessment quality and runtime qualification | M6, M7, M9 |
| G01–G20 · Cryptography | Default VAX1 uses a readable media token. Opt-in VAX2 and dual-format import are wired | Qualify enrollment, recovery and rotation. Protect Dock storage and enforce evidence origin | M1, M4 |
| H01–H19 · Intelligence | NVD candidates, signed definition validation and machine policy | Review, publication, sequence persistence and reassessment | M5, M7 |
| I01–I23 · Evidence | SQLite, bounded import, findings, review, CSV and print | Protected archives, retention, authorization and comparisons | M4, M7 |
| J01–J26 · Custody | Visit fields in shared records only | Issue, transfer, return, duration, overdue and loss | M3–M6 |
| K01–K22 · Audit | Registration changes and rejected import records | Attributed, searchable and tamper-evident history | M1–M4, M7 |
| L01–L19 · Central services | No custody synchronization service | Offline queue, approved API, conflicts, notifications and central views | M8 |
| M01–M19 · Qualification | Component tests exist. Runtime acceptance remains open | Simulation, fault tests, Windows and hardware evidence | M0, M9 |

The ranges preserve the discussion IDs. Each milestone below has a proposed accountable role. Assign named owners and record target dates after M0 establishes the Windows test environment, available staffing and site constraints.

## Decisions that affect implementation

| Question | Proposed decision | Consequence |
|---|---|---|
| Automatic import or employee confirmation? | Detect and screen automatically under a restricted service context. Require authentication for evidence access and custody changes. | Replace the current default auto-import path before a custody pilot. Cover both pilot flag settings. |
| Whole-drive hash or file hashes? | Sign an inventory of approved files, sizes and digests. Permit only validated result and receipt additions. | Dock alone issues visit clearance. A workstation never approves a changed baseline. |
| Installed or portable Agent? | Qualify the signed local shortcut with data-only media first. Qualify portable distribution separately for sites prohibiting installation. | Portable mode requires an independently trusted local verifier and approved staging. No USB shortcut can establish its own trust. |
| Unlock or enable AutoRun? | Unlock means permission to run a specific workflow. Keep Windows AutoRun and AutoPlay disabled before insertion and after ejection. | OS policy and hardware enforcement have separate tests. Never promise infection prevention from a hash or eject event. |
| Encrypt or sign definitions? | Require publisher signatures in every mode. Deliver encrypted packages for the requested pilot once recipient provisioning works. | Block issuance if required decryption keys are unavailable. Any signed-only deployment needs an explicit site decision. |
| Who can return media? | Reauthenticate the assigned employee. Permit a separately authenticated returner with supervisor approval and a reason. | Accept physical custody of suspicious media without declaring a successful import. Never share credentials. |
| When can files be removed? | Require durable protected storage, read-back verification and a matching import receipt. Honor any required second copy. | Cloud audit acknowledgement alone cannot prove an evidence backup. Never clear an entire results directory. |
| Cloud or offline? | Keep Dock operational within approved offline limits. Sync custody and audit metadata by default. Offer a private server. | Raw OT evidence stays local unless explicitly approved. Expired offline authority blocks new issuance while preserving returns. |
| One or many workstations? | Start with one enrolled workstation per visit. Add an explicit approved workstation list and independent receipt sequences for multi-host visits. | Reconcile missing, repeated and out-of-order receipts before reissue. A disconnected usage counter alone cannot guarantee a global limit. |
| Scan USB on OT hosts? | Require Dock malware screening and field integrity verification. Follow the approved site malware policy on the OT host. | Required scans must complete. Qualify performance before enabling them. Record any approved Dock-only mode. |

## Delivery sequence

M0 → M1 → M2 → M3 → M4 → M5 → M6 is the first complete local visit. M7 can start with M4 evidence fixtures and M5 definition contracts. M8 can start with M2 event schemas and M3 custody events. M9 qualifies the exact release candidate. Continue existing packages 0–1 throughout. Do not enable an incomplete workflow as the default.

### M0 — Reproducible baseline and simulation

**Owner** Windows engineering and QA · **Packages** 0–1 · **Needs** no physical media

- [ ] Capture SDK, dependency inventory, source revision and Windows build. Run the project-specific [setup checks](SETUP.md). Record failed, skipped and excluded tests separately. Preserve the existing collector exclusions.
- [ ] Put media discovery, volume identity, file operations, eject, scanner, clock, identity and sync behind narrow interfaces. Keep real Windows implementations as production defaults.
- [ ] Build a test-only temporary directory provider with synthetic users, two media IDs, signed test fixtures, fake clocks and controllable failures. Keep fake adapters, test roots and private keys out of shipped artifacts.
- [ ] Capture current default versus pilot behavior in regression tests. Include legacy evidence, malformed files, unavailable scanner, two connected volumes and duplicate imports.

**Local M0 evidence.** VaxDock builds with SDK 10.0.405 and has opened with a fresh database in default mode. A local harness against the built Dock assembly exercised insertion, repeat polling, same-letter volume replacement and reinsertion. Default mode dispatched three simulated imports and pilot mode dispatched zero. After package restore, the local xUnit suites passed with 38 Dock tests and 42 Agent tests. The run exposed stale .NET 8 guards in the Agent output path and an optional-field validation defect in Dock. Local framework-dependent ARM64 engineering publishes produced verified manifests for both apps. The packaged Agent help command succeeded and a test-assembly fixture was rejected before manifest creation. On 14 December 2026, commit `8fc72d7` built on Windows with .NET SDK 10.0.405 and passed all 94 Release tests (43 Agent and 51 Dock, zero failures or skips). The [Windows CI job](https://github.com/Rizzy1857/VaxDrive-VaxAgent/actions/runs/49250662464/job/151519604423) passed build, test, packaging and artifact upload. The local self-contained win-x64 packaging script restored its runtime packs and produced unsigned collector and Dock bundles. Their manifests matched the on-disk inventory, file sizes and SHA-256 hashes for all 2 collector files and 404 Dock files. The packaged Agent help command also passed. The Dock detector tests exercise simulated insertion and replacement through the test constructor. A follow-up Release run passed all 95 tests, including a regression that creates a simulated VAXDRIVE directory and verifies Windows media discovery ignores it. A local startup probe also ran that discovery path inside the self-contained win-x64 Dock process and confirmed the simulated directory was absent. A follow-up smoke check launched a disposable copy of the packaged Dock with a fresh database and a local simulated VAXDRIVE directory. It verified that the WPF dashboard loaded and the production detector selected no media after polling. The dashboard USB status was blank on initial startup with no media. This check covers startup and ordinary-directory exclusion. The broader M0 simulation and failure scenarios remain tracked above.

**Exit evidence:** Windows CI report, packaged file inventory and repeatable tests showing simulated media cannot be selected in a release build. A real USB is unnecessary for M0–M8 software tests.

### M1 — Trust, protected storage and event contracts

**Owner** Security engineering · **Packages** 2–3 · **Needs** M0

- [ ] Version User, Media, Visit, Issue, Receipt, Evidence, ImportReceipt, AuditEvent and Outbox contracts. Include stable IDs, versions, constraints and forward migration tests. Freeze canonical signed bytes and bounded parsers before wiring UI.
- [ ] Separate Dock recipient, definition publisher, release signer, visit issuer and enrolled workstation identities. Document key provisioning, storage, rotation, revocation, backup and recovery. Keep private keys off ordinary USB storage.
- [ ] Implement ADR-001 VAX2 recipient encryption and authenticated metadata. Bind visit, media, workstation, scan, definition digest and evidence digest to the appropriate signed records. Require protected collector identity for authenticated origin claims.
- [ ] Protect database, journals, backups and temporary exports under site-approved Windows access and encryption controls. Test restoration on a replacement Dock. Preserve a restricted, explicitly low-trust VAX1 import route. Never silently upgrade historical trust.
- [ ] Write audit and outbox records in the same transaction as state changes. Include event ID, actor or system, role, session, Dock, volume registration, visit, scan, UTC time, local sequence, outcome and reason. Exclude passwords, tokens, private keys and raw evidence. Anchor periodic signed checkpoints independently.

**Local M1 evidence.** Both applications compile the VAX2 recipient-only codec. It uses RSA-OAEP-SHA256 and AES-256-GCM, with the fixed header and wrapped key authenticated as associated data. Dock tests cover public-key round-trip, canonical prefix, wrong recipient, truncation and tampering. The Windows recipient provider resolves public and private key handles through pinned certificates and administrator policy. Certificate fixtures cover expiry, retained read keys, missing private keys, ambiguous matches and unknown pins. The explicit Agent VAX2 scan option and screened Dock import use the recipient provider. Dock fixtures exercise import without a legacy token and reject conflicting authenticated schema metadata. Shared workstation receipt signing and verification now bind VAX2 result bytes to the issued visit, workstation key and expected sequence. Test keys verify this contract. Dock persists verified issue reservations and receipt checkpoints in additive SQLite tables. The repository permits an identical reservation retry and advances the receipt sequence in the same transaction that stores the signed receipt. Its fixture covers restart, conflicting reservations, signer mismatch, replay and revoked media. Dock also archives encrypted VAX2 bytes with the receipt and checkpoint in one transaction. The SQLite fixture injects a read-back mismatch and proves rollback and retry, then verifies archive bytes after reopening. The visit store records cleanup confirmations and closes a reconciled visit only when every archived result has a matching recorded cleanup. It preserves archives and requires a higher sequence for reissue. Cleanup now has a durable intent tied to the visit, result digest and enrolled volume. A fixture proves intent recovery after restart and rejects a replacement volume or a completion without a prior intent. The Windows retirement operation now verifies the volume-qualified path and hashes the result through an exclusive handle, then marks that same handle for deletion. The Update USB pilot offers this operation only for already archived results after operator confirmation and malware screening. A Windows fixture verified exact-handle deletion and preservation of neighboring files. The screened Update USB return path now compares the returned issue with its Dock reservation, verifies receipts using the enrolled workstation key, decrypts and validates VAX2 evidence, and archives the encrypted bytes idempotently. A synthetic fixture covers a rejected schema, a valid retry, duplicate handling and tampering. Verified returns now index scans and findings with workstation-signed provenance in the same transaction as the receipt, encrypted archive and checkpoint. Dock retains the full returned snapshot in the encrypted archive. The fixture proves that a simulated archive write failure rolls back the index and that retry commits one scan. Update USB now offers explicit closure for a reconciled visit after cleanup. Dock screens the volume again and checks that every recorded receipt remains present and no result files remain. The operator confirms the expected count because the offline receipt chain cannot prove that an unobserved tail never existed. An isolated SQLite backup restored the archived VAX2 bytes, visit state and replay checks. Managed backup provisioning and recovery on a replacement Dock remain open, along with live issuance, physical USB qualification and host provisioning.

**Exit evidence:** independent review of trust design, migration and restore drill, positive and negative fixtures for wrong recipient, tampering, replay, stale keys and unsupported schemas. Prove historical records remain readable and loss of a signing key cannot authorize a silent fallback.

### M2 — Registered users and sign-in

**Owner** Dock and identity engineering · **Package** 2 · **Needs** M1

- [ ] Gate startup, deep links, imports, exports and administrative services behind an authenticated session. Open with employee ID and password or approved enterprise sign-in. Provide initial administrator enrollment without a shared default password.
- [ ] Add Registered Users with immutable employee ID, display name, department, designation, work email, site, role, status, last sign-in, assigned media and visit history. Support add, edit, suspend, reactivate, revoke and audited recovery.
- [ ] Prefer managed identity. For approved local accounts use a reviewed password verifier. Define offline validity, revocation refresh, inactivity lock, throttling, logout, password reset and privileged MFA. Require fresh authentication for returns and sensitive changes.
- [ ] Enforce permissions in services and UI. Record successes, failures and session duration. Retain historical attribution after account changes.

| Role | Default scope |
|---|---|
| Administrator | Users, media, policy and authorized exceptions. Publishing requires a separate publisher grant. |
| Analyst | Authorized assessments, triage, reports, candidate review and permitted visits |
| Field engineer | Assigned visits, preparation, return and assigned assessment summaries |
| Auditor | Read-only approved audit and assessment views |
| Supervisor grant | Approve exceptions for another employee. No self-approval. |

**Local M2 evidence.** The managed Dock startup path uses the authenticated Windows session and group SIDs. It checks role membership before opening the database, disables legacy automatic imports and guards the current dashboard actions. Fixtures cover role separation and the independent publisher grant. Managed policy deployment, service-level authorization, site isolation and session lifecycle remain open.

**Exit evidence:** role-by-operation tests, offline expiry, disabled account, failed recovery, stale session and direct service access tests. Confirm no credentials appear in logs, USB files, crash reports or sync payloads.

### M3 — Registration, screening and custody

**Owner** Dock engineering and operations · **Package** 2 · **Needs** M2

- [ ] Extend the local registry with site, assigned user, active visit and reasons for state changes. Keep registration status separate from visit status. Require one selected eligible device and recheck identity after each long operation.
- [ ] Add Pending, Active, Quarantined, Lost, Revoked and Retired states. Treat a Windows volume ID as local tracking only. Add a hardware identity provider for later qualification.
- [ ] Record site, purpose, assigned employee, allowed workstations, expected return, authorization expiration and assessment policy. Enforce one active visit per media ID in storage. Reserve issuance to one authoritative Dock while offline.
- [ ] Integrate Defender and policy-required ClamAV. Record engine versions, definition ages, duration and outcomes. Distinguish detections, unavailable tools, stale signatures, timeouts and removal. Block issuance on any required check failure. Notify security on detection, preserve incident references and require reviewed release from quarantine.
- [ ] Show available, outstanding, overdue and lost media. Record loss, notify supervisors, revoke future issuance and distribute signed policy updates. Never imply immediate offline revocation.

**Local M3 evidence.** Update USB rechecks that the confirmed media is still the sole VAXDRIVE candidate and its registration is active before and after screening, before import, and before each pending retirement. Isolated SQLite fixtures verify that lost or revoked registrations block screening and that revocation during a successful scan blocks the return callback. Two additional fixtures verify that a second VAXDRIVE or a same-letter replacement appearing during a successful scan blocks the return callback. Enrollment rechecks the sole selected volume after confirmation. Registry writes require registration permission and record the session name in the same transaction. Older history rows retain an unknown actor. Local fixtures cover denied writes, duplicate enrollment, status persistence, migration and rollback after a history failure. The Release suite passed 103 tests (43 Agent, 60 Dock). Both unsigned win-x64 bundles passed manifest verification. The physical-device scenarios remain part of M9.

**Exit evidence:** concurrent checkout yields one reservation. Simulated replacement, registration change, missing scanner, stale policy and malware verdict each block advancement with a distinct audit reason.

### M4 — Return, import and safe cleanup

**Owner** Evidence engineering · **Packages** 2–3 · **Needs** M3

- [ ] Record return detection immediately, even before login. Mask sensitive information on the locked screen. Ask for fresh authentication, matching employee or an approved transfer. Provide a return-only route and an incident route for unavailable employees.
- [ ] Stage bounded input from the same screened volume. Verify issue, receipts, digests, recipient, schema and sequence. Reconcile expected and observed results. Record rejected metadata separately from physical isolation. Protect suspicious evidence under the incident policy.
- [ ] For each valid scan, commit encrypted archive, source digest, indexed evidence, import receipt and audit event. Reopen and verify stored bytes. Check backup requirements. Reconfirm media identity and original file digest before retiring only that exact copy.
- [ ] Resume safely after a crash at each boundary. Same ID and same content is idempotent. Conflicting content requires review. Preserve failed or changed files and prevent reissue until reconciled. Handle legitimate no-scan returns with an explicit reason.
- [ ] Record check-in independently of any new checkout. Show physical return, authentication, import and closure times. Flag clock changes and unknown departure times. Display elapsed time only with a defensible start and end.

**Exit evidence:** exercise three results with one invalid, full disk, failed read-back, duplicate, interrupted cleanup, supervisor transfer and restart. No unverified deletion, duplicate assessment or silent closure. Demonstrate an offline employee return with test issue fixtures.

### M5 — Update USB, publish and check out

**Next software work.** Follow the [NVD review roadmap](NVD_REVIEW_ROADMAP.md) in order with M7. Work can start using saved candidates while M4 hardware qualification is pending.

- [ ] Phase 1. Refresh previously saved CVEs, retain source configurations and record a reason for each missing suggestion. Reconcile all 355 baseline IDs. Exercise repeated imports, interrupted pages and unchanged drafts.
- [ ] Phase 2. Add product selection and preview which rules each local alias affects. Keep ambiguous matches out of automatic selection.
- [ ] Phase 3. Reconcile NVD and issuing organization records. Preserve exclusions, source links and version boundaries. Require review of conflicting evidence before publication.

Dock already supports paged sync, editable suggestions, draft recovery, manual signing, sequence checks and local encrypted export. Live managed signing still requires certificate qualification.

The publication service checks an existing reservation and staged definition digest, reads back the manifest before publishing the signature, and verifies both files afterward. An in-memory target exercises interrupted publication, retry after reopening the store, conflicting content, disconnection and revocation. The Windows writer requires a pre-staged layout and empty results directory. It locks the verification directory, flushes each temporary file and renames it without overwriting existing files. Unexpected entries, including leftover temporary files, block publication pending reconciliation. A disposable local Windows fixture exercised file creation, conflict handling and layout rejection. The local Release suite passed 111 tests. The Agent supports the pilot encrypted definition profile described in SETUP. A fixture covers decryption, inner signature rejection, ciphertext tampering and mismatched pack versions. Publication checks identity/registration.cert as a bounded signed JSON record using a separate registration authority key. The version 1 payload binds the media ID, Windows volume path and validity window. The certificate must cover the visit through expiration and remain byte-identical throughout publication. Fixtures reject malformed, mismatched, stale, replaced and incorrectly signed records. A copied certificate and volume identity cannot establish hardware authenticity. The registry now offers explicit certificate provisioning after screening. Temporary certificate tests cover pin selection, expiry and missing signing keys. Production key enrollment, checkout UI integration, OS metadata policy and physical USB qualification remain open.

Update USB displays the open visit ID before screening. With no open visit, the operator can request screening only or also check the staged layout and registration using the pinned public certificate. Existing issue files block the latter check. The read-only check also verifies a detached publisher signature over the encrypted definition inventory, the machine sequence floor and the file digest. Publication rechecks the inventory against the reserved issue and requires validity through visit expiry. Dock persists the highest accepted USB definition sequence and inventory digest across sessions. SQLite fixtures cover concurrent updates, publisher changes, same-sequence conflicts and rollback rejection before publication writes. Dock compares the current visit with the confirmed selection before reading return files. Local SQLite fixtures cover closure, replacement, a new reservation during screening and a mismatched closure checkpoint.

Dock records the reserving session, signed validity window, issuer public key fingerprint and exact issue digest in the reservation transaction. The registration window shows these alongside the issue sequence. Older visits display unknown audit fields. Fixtures cover rollback on audit failure, preserving attribution on retry and refusing a shared issuer and workstation key.

**Local reservation evidence.** New reservations require a version 2 signed issue with the workstation ID and SHA-256 digest of its public key. Dock checks both against the supplied enrollment. Version 1 remains readable for existing visits and exact reservation retries. A local SQLite test admitted one of two competing signed visits. The Release suite passed 104 tests. The signing tests use ephemeral keys. Production issuer provisioning and checkout through the UI remain open.

**Owner** Dock and release engineering · **Packages** 2, 4 · **Needs** M4

- [ ] Replace the pilot success placeholder with a progress checklist. Authenticate, confirm registration and current media, screen, verify existing contents and finish any outstanding M4 return. Require explicit approval of the next employee, site, purpose and due time.
- [ ] Keep NVD downloads in candidate storage. Add review of vendor, product, versions, affected ranges, sources and exclusions. Require authorized publication of a signed, versioned snapshot. Persist the highest accepted sequence across restart. Reject expired, incomplete, downgraded or unknown-publisher packages.
- [ ] Stage encrypted definitions and signed release content in a new versioned location. Verify every staged file and reject unexpected content. Preserve the last verified version on interruption without restoring obsolete clearance.
- [ ] Sign the visit with opaque user reference, media ID, allowed workstation, expiry, sequence, definition digest and release manifest digest. Record the reservation before writing and verify the published issue from the media. Never write employee credentials.
- [x] Request normal Windows ejection after code acknowledgement or final closure. Show **Safe to remove** only after Windows confirms removal. Record the outcome locally and retry busy removal without repeating checkout or closure.
- [ ] Correlate observed physical removal with issuance and ejection in the audit trail. Reconcile unexpected removal after signing as a potentially live authorization. The current per-user diagnostic log is separate from the audit outbox.

**Exit evidence** includes one clean checkout, one return without checkout, rejected stale definitions, failed copy, busy eject, interrupted signing and removal after signing. Verify no second active issue or false safe-removal message. Repeat Windows VM tests with approved site hardware in M9.

### M6 — Trusted start and assessment receipts

The [Windows trials](FIELD_QUALIFICATION.md) covered a physical USB on one PC and a virtual USB across two Windows VMs. The installer rejected an unsigned Agent and a mismatched digest. Start Scan accepted the assigned workstation and rejected a different workstation ID. A standard Windows user completed a signed assessment in the lab. Repeat the full workflow with site signing and employee permissions on plant-approved hardware.

**Owner** Agent engineering and plant IT · **Packages** 2–3 · **Needs** M5

- [ ] Qualify the local Start Scan shortcut using the site-signed Agent and the [operator checklist](FieldOpsGuide.md). Verify independently provisioned trust, enrolled workstation, visit, media, revocation freshness, sequence, release and staged definitions before enabling deliberate start.
- [ ] For the portable option, use trusted local staging and verify the exact copy executed. Reject unexpected files, links, changed media and missing assets. Apply site-approved scanner policy. Never rely on a USB-resident shortcut for the trust decision.
- [ ] Retain local firmware, OS, software, service, task, port, USB history, process and CVE checks. Preserve per-module failures and the overall deadline. Keep diagnostic inventory-only mode visibly incomplete and separate from an authorized assessment. No automatic remediation or network discovery.
- [x] After verified publication, close the collection handles and request safe ejection. Keep the scan outcome visible and let the employee retry a busy ejection without collecting again.
- [ ] Qualify interrupted VAX2 result and signed receipt publication. Verify scan ID, visit, workstation, issue digest, sequence, previous receipt digest and result digest. Confirm read-back, record partial outcomes and reconcile orphaned results or receipts after interruption.

**Exit evidence:** complete M0's simulated visit through M4 return using real test signatures. Repeat with wrong workstation, changed package, replay, interrupted result write, timed-out module and missing receipt. Document that a valid signature cannot establish the truth of a compromised host's observations.

### M7 — Analyst review, intelligence quality and reports

- [ ] Phase 4 of the [NVD review roadmap](NVD_REVIEW_ROADMAP.md). Compare a proposed pack with its predecessor on the same inventory. Show added and removed findings before signing. Verify agreement with the Agent after encryption and decryption. Record false matches, missed versions and manual edits on both the baseline and a separate recent sample.

**Owner** Assessment engineering and security analysts · **Packages** 3–5 · **Needs** M4–M5 fixtures

- [ ] Retain evidence snapshots and version the assessment separately. Add curated OT vendor fixtures for ambiguous names, backported fixes, affected range boundaries, missing data and unsupported versions. Represent unknown and incomplete outcomes explicitly.
- [ ] Compare two visits on the same asset and reassess one snapshot with two approved rule sets. Label changes caused by inventory versus intelligence. Require comparable follow-up evidence before marking remediation verified.
- [ ] Add filters for employee, site, media, visit, workstation, incident and time. Show custody history, durations, assessment count, outstanding returns, malware and integrity outcomes, definition versions, administrative actions and exports.
- [ ] Check scope at query and export time. Test CSV escaping, print redaction, protected report handling and retention. Keep append-only corrections and log access to sensitive reports.

**Local M7 evidence.** Device details show the provenance of the latest evidence. Missing completeness stays unknown, unverified origin is visible, and scan history counts findings again after suppression expires.

**Exit evidence:** analyst can reconstruct a visit, explain a changed finding and identify a missing check. An unauthorized employee cannot retrieve another site's evidence by direct ID, export or search.

### M8 — Central audit and cloud synchronization

**Owner** Platform engineering and data governance · **Needs** M1–M3 contracts, M4–M7 events for acceptance

- [ ] Approve hosting region or private deployment, authorized fields, retention, deletion, legal holds and who can access each site. Default to employee reference, media, visit, Dock, event times, outcomes, digests and counts. Keep detailed OT data local by default.
- [ ] Authenticate each Dock to the service, authorize site scope and rotate credentials. Use encrypted transport, protected server storage, backups and restore tests. Keep Agent disconnected.
- [ ] Deliver committed outbox events with stable IDs, per-Dock sequence, bounded retries and server acknowledgement. Store server receipt time separately. Show pending age, failures, retry status and last success. Reconcile gaps and duplicates without rewriting historical timestamps.
- [ ] Provide central users, media, policy distribution, revocation, overdue alerts and incident notifications. Reject conflicting assignments for review. Offline non-owner Docks may record a provisional return but cannot reissue until reconciled. Define who can decrypt an alternate-Dock return before enabling it.
- [ ] Protect central audit history against silent alteration and alert on missing checkpoints. Test access isolation, stale policy, outage, queue exhaustion, duplication and delayed delivery.

**Local M8 evidence.** New scan imports enqueue one versioned audit event in the same SQLite transaction as the evidence index. The return fixture confirms rollback removes the event and a successful retry produces one pending event. Network transport, acknowledgements and central custody views remain open.

**Exit evidence:** complete an offline return, restart Dock, reconnect and replay after a lost acknowledgement. Central history shows one logical event per ID, both original and server times, no credentials or unauthorized OT payloads. Confirm incident delivery and private-server recovery.

### M9 — Hardware, Windows and field qualification

**Owner** Plant IT, hardware owner, QA and independent security reviewer · **Package** 6 · **Needs** integrated candidate and representative equipment

- [ ] Record supported Windows builds, privileges, endpoint tools, USB models, device identity assurance, write protection and storage layout. Verify AutoRun, AutoPlay and application-control policies before insertion. Test physical protection separately from application refusal.
- [ ] Exercise actual Defender and configured ClamAV, media replacement, full drive, busy handles, interrupted update, surprise removal, confirmed eject, repeated insertion and return on another Dock. Use approved lab fixtures only.
- [ ] Measure baseline and scan CPU, memory, disk activity, duration, host changes and network traffic on representative machines. Agree limits with plant owners before testing. Verify packaged Agent zero egress and deadline behavior, including non-cancellable work.
- [ ] Rehearse key compromise, lost media, suspended employee, stale offline policy, archive restoration, cloud outage and rollback. Verify old evidence remains reviewable. Conduct independent review and a supervised issue-to-return drill.
- [ ] Archive build digest, test matrix, observed failures, residual risks and named sign-offs against the [hardware requirements](HARDWARE_REQUIREMENTS.md), [field guide](FieldOpsGuide.md) and [incident runbook](IncidentRunbook.md). Update operator documentation before pilot expansion.

**Exit evidence:** a signed decision for each qualified configuration. A failed gate blocks that configuration. Do not infer portable, multi-host, hardware-lock or malware-free guarantees from the local shortcut pilot.

## Operational states and recovery

| Event | Durable state | Permitted recovery |
|---|---|---|
| Registered, no visit | Available if active | Prepare a visit |
| Reserved, publication incomplete | Preparing | Reconcile staged files, media and authorization before retry |
| Signed, eject unconfirmed | Awaiting eject | Retry eject or account for outstanding authorization |
| Confirmed release | Checked out | Track due time, loss or return |
| Media reappears | Return detected | Screen and authenticate, preserve detection time |
| Custody accepted, evidence incomplete | Returned, review required | Resolve exceptions without attributing continued possession to employee |
| Archive verified, cleanup pending | Cleanup pending | Retry matching files only |
| Return fully reconciled | Closed | Remain available or explicitly check out again |
| Malware, identity conflict or suspected tampering | Separate incident hold | Preserve evidence and require authorized review |

Use a separate sync status for every transaction. A disconnected server does not turn a returned USB into an overdue one. Local audit failure blocks issuance and deletion. Record unavoidable physical returns through the approved incident procedure until logging recovers.

## First reviewable changes and release policy

1. **Baseline PR:** record both startup paths, add temporary media and clock adapters, fixture isolation tests and a release-artifact exclusion check. No production behavior change.
2. **Contracts PR:** introduce versioned records, migration fixtures, uniqueness constraints and failing-path tests for visit, import and outbox transactions.
3. **Trust PRs:** review ADR-001 implementation choices, separate key providers, VAX2 fixtures and archive recovery. Reject test keys in production.
4. **Identity PRs:** add user and role services, then gate both startup paths before exposing user management and custody screens.
5. **Workflow PRs:** land M3–M6 in order behind the pilot flag. Keep production issuance unavailable until end-to-end gates pass. Develop M7–M8 against shared fixtures.
6. **Qualification PR:** attach M9 evidence and update the README, setup, field guide, release checklist and migration guidance.

For each change record inventory IDs, tests run and skipped, data migration, rollback, owner and residual risk. Use additive migrations and verified backups. On rollback disable new issuance, retain outstanding visits, preserve archives and queued events, and route returns through a trusted recovery build. Never silently resume unauthenticated imports or issue weaker formats.

## Decisions to close before field rollout

| Decision owner | Decision and deadline |
|---|---|
| Security and IT | Identity provider, offline grace period, privileged MFA, key custody and recovery before M1–M2 production configuration |
| Operations | Sites, assignment limits, exception approvers, overdue escalation and required backup copies before M3–M4 acceptance |
| Plant IT | Installed versus portable eligibility, supported Windows builds, malware policy, approved host impact and media hardware before M5–M6 qualification |
| Data owner | Metadata allowlist, retention, hosting, export permissions and alternate-Dock access before M8 connects to live data |
| Release owner | Confirm supported configurations, unresolved risks and rollback authority before M9 approval |
