# Architecture: observed implementation and proposed boundary

The managed field deployment uses a signed local Agent with a data-only USB. The [workstation setup](SETUP.md#install-the-local-start-scan-shortcut) documents the local entry point, and the [lab evidence](FIELD_QUALIFICATION.md) records its qualification status.

Updated 2026-12-31. Findings refer to [SECURITY_AUDIT](SECURITY_AUDIT.md). Target components below remain design requirements unless the current-status text says otherwise.

## Current compiled paths

```text
Start menu shortcut -> installed VaxAgent.exe --start-scan
  -> one removable VAXDRIVE, signed visit, workstation, employee, code and time checks
  -> antivirus screening and signed definition verification
  -> local assessment, VAX2 result and signed receipt, read-back
  -> close handles, request Windows removal, show scan and removal outcomes

Other AgentCli commands outside a managed visit
  --help/--version -> output only, with no scanner bootstrap
  --scan / --scan-vax2 [root] -> Program -> shared bounded publisher-signature DefinitionLoader
                -> sequential isolated local checks under one overall deadline
                -> schema-v2 evidence with retained inventory/module outcomes
                -> --scan: media token -> HKDF -> AES-GCM + HMAC -> atomic VAX1
                -> --scan-vax2: enrolled recipient -> RSA-OAEP-SHA256 + AES-GCM -> atomic VAX2

VaxDock startup -> Windows access check -> sign-in confirmation -> SQLite + drive-label polling
  -> managed USB return: operator confirmation -> screening -> receipt and result verification
  -> archive and local audit -> verified retirement -> closure and eject request

Screened import formats
  -> VAX1: media token, HMAC verification, decryption
  -> VAX2: enrolled recipient private key, authenticated decryption
  -> strict bounded schema validation -> transaction
  -> WPF review/status edits -> CSV/print exports

Dashboard -> NvdSyncService -> keyword/individual CVE retrieval
          -> candidate review and product filtering
          -> authorized manual signing -> installed rules -> encrypted package export
```

The portable collector project now excludes network discovery, daemon/bootstrap, self-update, alert/report helpers, memory scanning, hardware-vendor stubs and Dock/NVD data code from compilation. Their source remains temporarily for deliberate removal or extraction and does not qualify those capabilities. Related placeholder tests are excluded from the collector qualification suite. The legacy wire format remains `VAX1 | nonce(12) | tag(16) | ciphertext length(4, big endian) | ciphertext | HMAC(32)`; HMAC covers nonce, ciphertext and tag. Do not alter this silently when changing keys or schemas.

Legacy `--scan` outside a visit uses VAX1. Standalone VAX2 authenticates the envelope header and wrapped key and imports as `vax2-recipient-only`. After Dock verifies a signed visit receipt against the archived bytes, the scan has `vax2-signed-workstation` provenance. Windows machine policy pins recipient certificates and configures definition publisher keys and the minimum accepted definition sequence. See [setup](SETUP.md#vax2-recipient-certificate-enrollment).

In the USB pilot, Update USB screens the selected media. For a drive without an open visit it can verify the registration certificate and signed inventory of encrypted definitions. For a reserved visit it verifies receipts, archives evidence and reconciles cleanup. Release access requires managed Windows policy. See the [current delivery status](DELIVERY_PLAN.md#current-delivery-status) and [USB setup](SETUP.md#pilot-usb-registration-certificates).

### Windows removal

Dock and Agent share one removal implementation. Checkout starts it after code acknowledgement. The field scan starts it after reading back all three result files. Return starts it after final closure. An intermediate archive or retirement leaves the drive connected.

The application matches the volume GUID to a disk interface, verifies a single partition and selects its dedicated removable USB parent. It releases its own handles before the [Windows eject request](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_request_device_ejectw). A busy refusal permits a bounded retry against the same device. After Windows accepts a request the application only checks for confirmation. The letter must be unused and the original device node gone or [held for ejection](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/cm-prob-held-for-eject).

The [removal log and Agent exit codes](SETUP.md#usb-removal-and-the-completion-screen) distinguish saved evidence from removal confirmation. Retrying removal never reissues a visit, repeats collection or rewrites evidence. Physical unplugging and the identity of the person holding the USB remain outside this check.

## Target architecture

```text
Trusted release/definition publisher (private signing key)
    -> authenticated, versioned bundles -> operator-approved media

Untrusted Windows host
    -> bounded local collectors -> versioned immutable evidence
    -> reviewed encrypted envelope for Dock recipient -> writable evidence media

Untrusted media -> Dock import boundary (limits, issuer policy, schema validation)
    -> protected evidence store -> versioned assessment engine
    -> finding lifecycle + evidence-linked review -> escaped exports

Connected intelligence staging in Dock
    -> bounded NVD/advisory retrieval -> reviewed applicability mappings
    -> atomic validated intelligence snapshot -> offline reassessment
```

Keep the collector independent of SQLite, WPF, NVD and alert transport. A small shared contracts/envelope library may be justified; avoid building a plugin framework until multiple real implementations require one. Keep network discovery out of the baseline dependency closure. The optional future network tool gets its own safety policy and qualification.

## Data contracts to establish before coding

- **Evidence:** schema version, unique scan ID, registered asset ID plus observed identity/confidence, collector version/profile, start/end time, source clock trust, raw bounded observations, module outcomes and errors. Retain installed software, services, tasks and actual patch evidence. Do not label OS version as patch coverage.
- **Assessment:** immutable evidence hash, intelligence snapshot ID/hash, matcher version, candidate/confirmed/unknown applicability, supporting observations and source advisory. Rematching creates a new assessment.
- **Finding lifecycle:** stable asset/component/advisory identity separate from per-scan observations; owner, due date, exception rationale/expiry, approval reference and reviewer events. Verification references a later adequate scan.
- **Envelope:** algorithm/version, recipient and issuer IDs, authenticated metadata and explicit size bounds. Preserve a bounded legacy reader only if migration requires it, with low-trust provenance. Never silently reinterpret VAX1 or upgrade its trust.
- **Definitions:** exact authenticated bytes, schema/version, publisher key ID, monotonic sequence, validity information and source provenance. All consumers share one validation policy.

## Security and operational invariants

Treat target observations, media metadata, imported JSON, network responses and report strings as untrusted. Unknown issuer material cannot enroll itself. Publisher keys stay off collectors. Successful decryption does not prove observation truth. Validate before allocation, persistence, rendering or activation. Reject paths escaping configured roots, including links and platform-specific path forms.

One overall deadline governs collection. Collectors return isolated results; sealed evidence cannot be mutated by timed-out work. Non-cancellable host calls need a process boundary. The baseline must create no intentional network traffic or persistent host configuration. Normal OS execution artifacts remain possible and must be measured.

Dock uses operation-scoped database connections with a controlled writer queue and versioned migrations. Store under protected application data, define backup/retention and encryption requirements, and make disk/permission failures visible. Keep original evidence and audit events append-only at the application layer; this alone does not resist a workstation administrator.

## Decisions still requiring implementation evidence

Recipient key custody/recovery, issuer enrollment, signature algorithm/library, storage encryption choice, maximum evidence sizes, supported Windows/runtime matrix, asset identity rules and performance budgets. Record each decision with its threat assumptions and tests. Do not choose a hardware brand as a substitute for an implemented cryptographic interface.
