# Development setup

This is a lab-development guide, not a production deployment procedure. Read [SECURITY_AUDIT](SECURITY_AUDIT.md) and [ROADMAP](ROADMAP.md) first.

Use a disposable Windows environment with the .NET 10 SDK. `global.json` allows newer stable .NET 10 feature bands. Both applications and their test projects target `net10.0-windows`. VaxDock uses WPF. Check the exact Windows edition and build against the [Microsoft support matrix](https://learn.microsoft.com/en-us/dotnet/core/install/windows) before qualifying a deployment.

From the repository root, the intended baseline commands are:

```powershell
dotnet restore Tests/VaxAgent.Tests/VaxAgent.Tests.csproj
dotnet restore Tests/VaxDock.Tests/VaxDock.Tests.csproj
dotnet build VaxAgent/VaxAgent.csproj -c Release
dotnet build VaxDock/VaxDock.csproj -c Release
dotnet test Tests/VaxAgent.Tests/VaxAgent.Tests.csproj -c Release
dotnet test Tests/VaxDock.Tests/VaxDock.Tests.csproj -c Release
dotnet list VaxAgent/VaxAgent.csproj package --vulnerable --include-transitive
dotnet list VaxDock/VaxDock.csproj package --vulnerable --include-transitive
```

These commands were not run during the source audit: the review host lacks `dotnet` and is not Windows. Capture failures as baseline work; do not suppress them or claim a passing build. Test projects and native/runtime dependencies also need advisory coverage. Vulnerability checks require access to current advisory data.

Do not run retired `InstallService.ps1`; it now exits with an error and makes no system changes. The replacement `PrepareUsb.ps1` only copies a verified engineering collector into a new versioned directory on a Windows-reported removable volume. It does not format media, change write-protection policy, overwrite an existing destination, or make the unsigned bundle field-ready. Test it with mocked disk APIs and disposable virtual disks. The baseline collector no longer compiles the active network-discovery surface, but that needs packet-capture confirmation on the packaged binary before plant use. Do not copy real keys into `.env`; the existing tracked file still requires private classification and history remediation under A18.

VaxDock runs a Microsoft Defender custom scan when it detects a Windows-reported removable volume labeled VAXDRIVE. Prepare Drive runs a fresh scan before writing a trusted definition pack. The scan runs without automatic remediation. Import and preparation remain blocked on detection, scanner failure, timeout or a detected volume change. Reinsert the drive to retry automatic import. Qualify Defender availability and permissions on the Dock workstation and verify the flow with disposable media before pilot use. This is a VaxDock application control. Plant endpoints and the standalone engineering copy script have their own workflows.

### Optional ClamAV scan

Install ClamAV on the Dock workstation and populate its official signature database with [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) or the site's approved offline update process. Keep the executable and signatures in administrator-controlled directories on a fixed drive. Set both paths in the terminal that launches VaxDock.

```powershell
$env:VAXDOCK_CLAMSCAN = 'C:\Program Files\ClamAV\clamscan.exe'
$env:VAXDOCK_CLAMAV_DATABASE = 'C:\ProgramData\ClamAV\database'
dotnet run --project .\VaxDock\VaxDock.csproj
```

Use the actual installation and database paths. With neither variable set, VaxDock uses Defender. Setting either variable makes ClamAV required after Defender, including when configuration is incomplete. ClamAV checks the USB recursively with official signatures and rejects a database older than seven days. A detection, scan error, or reported file scan limit blocks import and preparation. The scanner runs without automatic cleanup. Qualify this configuration with disposable media before enabling it for plant visits.

For runtime tests, use synthetic data, an isolated lab network and explicit test identities. The operator launcher no longer selects MOCK. Version and help do not initialize the scanner or hardware bootstrap. Double-clicking the executable with no arguments prints usage rather than scanning.

`scripts/build_release.ps1` creates separate unsigned engineering bundles under `artifacts/release`. It fails if expected executables are missing and does not copy `.env` or create placeholder native libraries. These bundles are not field releases; publisher signing and verification remain work package 2.

No Arduino/HID flashing or hardware-vendor SDK installation is required for the proposed baseline. Native packet capture is only relevant to existing network paths and must be excluded or separately qualified. See [hardware qualification](HARDWARE_REQUIREMENTS.md) for the supported-platform evidence required before a pilot.

## Managed security policy

Provision policy in the 64-bit Windows registry through the site's administration tools.

- Under `HKLM\SOFTWARE\Policies\VaxDrive\Definitions`, set the positive QWORD `MinimumSequence` and add a `Publishers` subkey. Each value in `Publishers` is a REG_SZ mapping the signed envelope's key ID to its approved ECDSA P-256 public key in PEM format. Advance the floor to retire older packs. Deploy trust policy independently of removable media.
- Creating `HKLM\SOFTWARE\Policies\VaxDrive\UsbScanning` requires both Defender and managed ClamAV. Set REG_SZ values `ClamScanPath`, `ClamDatabasePath` and `ClamScanSha256`. Use administrator-controlled fixed-disk directories for binaries, dependencies and official signatures. Restart VaxDock after provisioning the policy and update the hash pin when upgrading the executable. Invalid settings or a hash mismatch block the USB operation.

### VAX2 recipient certificate enrollment

The recipient provider reads the 64-bit machine policy at `HKLM\SOFTWARE\Policies\VaxDrive\Evidence`. Set `CurrentRecipientId` to the recipient GUID in hyphenated form. In the `Recipients` subkey, create a REG_SZ value named for that GUID containing the certificate's 64-character SHA-256 digest. Provision the policy independently of removable media.

Deploy the public certificate to Local Computer → Personal on approved Agent hosts. On the designated Dock, enroll the matching certificate with its private key and grant key use only to the intended Dock identity. Use RSA of at least 3072 bits. If the certificate declares key usage, include Key Encipherment.

For rotation, enroll a new certificate under a new GUID before switching the current recipient. Retain approved prior pins and protected private keys on Dock for archive recovery. Test backup and recovery under the site's key custody policy before enabling VAX2 writes.

After enrolling the certificates, use `VaxAgent.exe --scan-vax2 [drive-root]` for recipient-encrypted evidence. Missing key policy fails the scan request. Dock's screened import recognizes both envelope formats. It resolves VAX2 keys through machine policy and records recipient-only provenance. The existing `--scan` command writes legacy VAX1 evidence.

### Managed Dock sign-in

Create `HKLM\SOFTWARE\Policies\VaxDrive\DockAccess` in the 64-bit registry to enable Windows-session access checks. Set each configured REG_SZ role value to an approved Windows group SID. Supported values are `Administrator`, `Analyst`, `FieldEngineer`, `Auditor` and `Publisher`. Restart Dock after changing policy or Windows group membership.

Dock always shows a required startup sign-in screen with the authenticated Windows account and Dock roles before opening its database. Choose **Sign in** to open the dashboard or **Exit** to close Dock. Without DockAccess policy, Release denies access. Debug accepts a local administrator grant only for the Windows SID in VaxDock/obj/development-admin.sid. Delete this ignored file to revoke the grant. Dock rechecks access after sign-in and every five seconds while the UI is responsive. A changed role or failed check closes the session. Windows group membership changes require a fresh Windows sign-in. A configured DockAccess policy always takes precedence. The Debug grant includes development publishing with separate per-user Windows CNG keys. Test packs are stored in the definitions/development subfolder and encrypted exports under %LOCALAPPDATA%\VaxDock\DevelopmentExports. Company signing requires a managed Publisher. To use a different account, switch users in Windows and reopen Dock.

Managed Dock closes when Windows reports a session lock, sign-out, or disconnect. Reopen Dock after signing in or unlocking Windows. Dock checks group membership again before showing the account confirmation. Administrators and auditors can open **Recent sign-ins** to view the last 100 confirmed sign-ins in the local Dock database. Each entry records the Windows account and UTC confirmation time. **Sign out of Dock** closes the app and leaves the Windows account signed in. Recent sign-ins shows the end time and reason when Dock can record a normal shutdown. An abrupt termination can leave those fields blank.

The Publisher grant is separate from the Administrator role and requires an additional Dock role to open the app. Managed mode checks access before opening the database, suppresses legacy automatic imports and gates dashboard actions by role. Use a single approved site database for this stage. For USB returns, Dock displays the current account in the confirmation dialog and checks the current Windows session and media permissions again before processing screened evidence. This confirmation uses the existing Windows session. Site-scoped data access, account management, fresh credential prompts and session expiry remain open.

### Pilot USB registration certificates

Dock reads the 64-bit machine policy `HKLM\SOFTWARE\Policies\VaxDrive\UsbRegistration`. Set `CertificateSha256` (REG_SZ) to the 64 hexadecimal digits of the dedicated signing certificate's SHA-256 fingerprint and `ValidityDays` (REG_DWORD) to a positive lifetime. The Local Machine Personal store must contain exactly one matching valid P-256 certificate with digital signature usage and an accessible private key. The USB record expires at the earlier of the policy lifetime and signer expiration.

In USB registrations, select an active registration with no open visit and choose **Provision selected USB certificate**. Confirm the drive and asset label. The pilot requires the sole connected VAXDRIVE to have empty `identity`, `verification` and `results` directories and a `definitions` directory containing `definitions.enc` and optionally the two publisher files described below. Extra root entries block provisioning. After screening, Dock creates and reads back `identity/registration.cert`. An existing file blocks replacement. The signed record binds the local Windows volume ID to the registration. Physical clone resistance and site deployment remain unqualified.

For a registered drive with no open visit, select **Update USB**. Choose **Yes** to run screening and verify the layout, registration certificate and signed definition inventory, **No** for screening alone, or **Cancel** to stop. Verification uses the pinned public certificate and checks that the verification and results directories are empty. Dock reports the registration expiry in UTC. The check leaves the drive unissued.

The pilot verification step requires two publisher files beside `definitions.enc`. Each is limited to 16 KiB. The publisher signs the exact UTF-8 bytes of `inventory.json` using the existing detached definition signature format in `inventory.json.sig.json`. The inventory has case-sensitive fields `Version` (1), `PublisherKeyId`, `PackVersion`, `Sequence`, `Generated`, `ExpiresAt` (ISO 8601 timestamps) and `Database`. The latter contains `Name` (definitions.enc), `Length` (1 through 8388608 bytes) and `Sha256` (uppercase hexadecimal). Dock checks the machine publisher policy and minimum sequence, verifies the encrypted file and displays the version and sequence. The Agent verifies the enclosed rules using the pilot profile below. Successful Update USB verification and publication checks save the highest accepted USB inventory sequence and a digest of its parsed fields in the Dock database. Screening alone leaves the checkpoint untouched. The machine minimum also applies. Publisher rotation continues the same sequence. An identical inventory can be retried, but changed content requires a higher sequence. Restoring an older Dock database can restore an older checkpoint, so verify the machine minimum before resuming operations.

### Pilot encrypted definitions on the Agent

The pilot uses a dedicated workstation RSA key of at least 3072 bits. Provision the current certificate and private key under Local Machine Personal. Under the 64-bit machine policy `HKLM\SOFTWARE\Policies\VaxDrive\Definitions`, set `RecipientId` to the hyphenated recipient GUID and `RecipientCertificateSha256` to the 64-digit certificate fingerprint, both REG_SZ. Keep this key separate from the Dock evidence recipient. The workstation also needs the definition publisher keys and minimum sequence.

The pilot reuses the VAX2 encryption envelope with schema 1 and SHA-256 of the UTF-8 text `VaxDrive.Definitions.v1` in the header digest field. The plaintext contains a four-byte big-endian signature metadata length, the exact detached signature JSON and the exact signed rules JSON, in that order. The publisher signs the outer inventory after encryption. The Agent checks the outer inventory, decrypts in memory, verifies the inner publisher signature and checks publisher ID, version, sequence and expiry coverage. Any encrypted package file selects this path. Verification failure leaves the inventory scan with incomplete assessment. A directory containing only the legacy signed JSON pair continues to use the original loader. The local fixture uses ephemeral keys. Production publishing and the machine-store round trip require qualification.

### Manual publication from an NVD download

In a managed Dock session with the Publisher role, choose **Install Definitions**, then **Manually sign current definitions**. Review the latest NVD download against vendor advisories. Select only rules you can express with the installed software name and an inclusive numeric version range. Enter the pack validity and confirm publication. The original download stays in candidate storage. The signed pack becomes available in **View Definitions**.

Under the 64-bit machine policy `HKLM\SOFTWARE\Policies\VaxDrive\DefinitionSigning`, set REG_SZ values `PublisherKeyId` and `CertificateSha256`. The publisher ID must already exist in definition trust policy. The certificate pin identifies an ECDSA P-256 certificate in Local Machine Personal whose private key is accessible to the authorized publisher. Grant private key access through Windows and provision the matching public key independently. Coordinate publication across Docks when they share a publisher. Manual publication installs the signed JSON pair locally. Encrypted USB packaging is a separate operation.

For each reviewed NVD rule, enter the vendor advisory URL and any review notes. Notes are reference material. Applicability is determined by the configured software match and inclusive version bounds. The signed pack retains the Publisher account, time, sequence and review details. Dock records the pack digest in its local sequence checkpoint.

To create a local USB definitions package, choose **Install Definitions ? Export encrypted definitions** and select a signed JSON pack. Dock requires access to the same publisher signing key and the Agent's RSA recipient public certificate, pinned with `RecipientId` and `RecipientCertificateSha256` under the machine `Definitions` policy. Dock saves the encrypted file, inventory and inventory signature in a new folder under `%LOCALAPPDATA%\VaxDock\DefinitionExports`.

### Dashboard USB checkout

Use **Check out USB** for one active registered drive with valid registration and signed definitions already staged. The 64-bit machine policy `HKLM\SOFTWARE\Policies\VaxDrive\UsbCheckout` requires three REG_SZ values.

- `WorkstationId` is the assigned workstation GUID in hyphenated form.
- `IssuerCertificateSha256` pins a P-256 issuer certificate in Local Machine Personal. Grant the Dock operator access to its signing key.
- `WorkstationCertificateSha256` pins the enrolled workstation's P-256 public certificate in Local Machine Personal.

Use different keys for registration, checkout issuance and workstation receipts. Dock screens the media, verifies registration and definitions, reserves the next sequence and verifies the published manifest. The optional REG_DWORD `DurationMinutes` under the 64-bit machine policy `HKLM\SOFTWARE\Policies\VaxDrive\UsbCheckout` sets the maximum visit duration in minutes. The default is 30. For four hours enter decimal 240. Zero, negative signed values and wrong types block checkout. Dock displays the maximum before screening and checks the policy again before issuance. Registration, definitions and checkout certificates can shorten the signed lifetime. The success message shows the actual UTC expiry. Existing visits retain their signed deadline. This setting controls issuance and requires a trusted field verifier for offline enforcement.

The pilot dashboard shows an activity bar and the latest per-engine screening results for Update USB and Check out USB. The first unsuccessful required scanner stops the operation. A detection or error message requires review. File-level isolation and automatic physical locking are pending. If publication stops after reservation, keep the USB at Dock for reconciliation. Existing visit files block new checkout. Use Windows to eject after a successful checkout.
