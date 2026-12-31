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
dotnet list VaxDrive.slnx package --vulnerable --include-transitive
```

Record failed and skipped tests separately. The [Windows verification](FIELD_QUALIFICATION.md) included the [optional live ClamAV fixture](#automatic-isolation-and-removal). The solution-wide NuGet check covers both apps and both test projects. It needs current advisory data. Review native and runtime dependencies separately.

The retired `InstallService.ps1` exits with an error and makes no system changes. The replacement `PrepareUsb.ps1` copies a verified engineering collector into a new versioned directory on a Windows-reported removable volume. It leaves formatting, write protection and existing files alone. Test with mocked disk APIs and disposable virtual disks. The baseline collector excludes active network discovery. Confirm packaged behavior with a packet capture before plant use.

Git ignores local `.env` files. Use `.env.example` for the template and keep credentials out of commits. Versions through `88e7020` include a tracked `.env`. Its owner still needs to review historical values privately and rotate any live credentials under A18.

Managed Dock reports a connected VAXDRIVE and waits for the operator to select an action. The legacy automatic import path is disabled in managed mode. Microsoft Defender and any configured ClamAV scanner screen the selected drive before processing. Import and preparation remain blocked on detection, scanner failure, timeout or a detected volume change. Qualify scanner availability and permissions on the Dock workstation with disposable media before pilot use.

### Optional ClamAV scan

Install ClamAV on the Dock workstation and populate its official signature database with [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) or the site's approved offline update process. Keep the executable and signatures in administrator-controlled directories on a fixed drive. Set both paths in the terminal that launches VaxDock.

```powershell
$env:VAXDOCK_CLAMSCAN = 'C:\Program Files\ClamAV\clamscan.exe'
$env:VAXDOCK_CLAMAV_DATABASE = 'C:\ProgramData\ClamAV\database'
dotnet run --project .\VaxDock\VaxDock.csproj
```

Use the actual installation and database paths. With neither variable set, VaxDock uses Defender. Setting either variable makes ClamAV required after Defender, including when configuration is incomplete. ClamAV checks the USB recursively with official signatures and rejects a database older than seven days. A detection, scan error, or reported file scan limit blocks import and preparation. Initial screening runs without automatic cleanup. The registered pilot can request Defender remediation separately. Qualify this configuration with disposable media before enabling it for plant visits.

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

In a managed Dock session with the Publisher role, choose **Install Definitions**, then **Manually sign current definitions**. Review the latest NVD download against vendor advisories. Use **Fetch CNA evidence** or **Import CNA CVE JSON** for the selected CVE. Confirm the product identity, affected version range and vendor evidence in the review notes. Numeric bounds may be inclusive or exclusive. When the vendor uses V-prefixed numeric versions, choose the matching installed version format only after confirming the ordering. Packs using that format are signed as definition schema 2 and require the updated Agent; older Agents reject the pack. Other numeric rules continue using schema 1. Enter the pack validity and confirm publication. The original download stays in candidate storage. The signed pack becomes available in **View Definitions**.

Under the 64-bit machine policy `HKLM\SOFTWARE\Policies\VaxDrive\DefinitionSigning`, set REG_SZ values `PublisherKeyId` and `CertificateSha256`. The publisher ID must already exist in definition trust policy. The certificate pin identifies an ECDSA P-256 certificate in Local Machine Personal whose private key is accessible to the authorized publisher. Grant private key access through Windows and provision the matching public key independently. Coordinate publication across Docks when they share a publisher. Manual publication installs the signed JSON pair locally. Encrypted USB packaging is a separate operation.

For each reviewed NVD rule, enter the vendor advisory URL and any review notes. Notes are reference material. Applicability is determined by the configured software match and inclusive version bounds. The signed pack retains the Publisher account, time, sequence and review details. Dock records the pack digest in its local sequence checkpoint.

To create a local USB definitions package, choose **Install Definitions ? Export encrypted definitions** and select a signed JSON pack. Dock requires access to the same publisher signing key and the Agent's RSA recipient public certificate, pinned with `RecipientId` and `RecipientCertificateSha256` under the machine `Definitions` policy. Dock saves the encrypted file, inventory and inventory signature in a new folder under `%LOCALAPPDATA%\VaxDock\DefinitionExports`.

### Dashboard USB checkout

Use **Check out USB** for one active registered drive with valid registration and signed definitions already staged. The 64-bit machine policy `HKLM\SOFTWARE\Policies\VaxDrive\UsbCheckout` requires three REG_SZ values.

- `WorkstationId` is the assigned workstation GUID in hyphenated form.
- `IssuerCertificateSha256` pins a P-256 issuer certificate in Local Machine Personal. Grant the Dock operator access to its signing key.
- `WorkstationCertificateSha256` pins the enrolled workstation's P-256 public certificate in Local Machine Personal.

Use different keys for registration, checkout issuance and workstation receipts. Dock screens the media, verifies registration and definitions, reserves the next sequence and verifies the published manifest. The optional REG_DWORD `DurationMinutes` under the 64-bit machine policy `HKLM\SOFTWARE\Policies\VaxDrive\UsbCheckout` sets the maximum visit duration in minutes. The default is 30. For four hours enter decimal 240. Zero, negative signed values and wrong types block checkout. Dock displays the maximum before screening and checks the policy again before issuance. Registration, definitions and checkout certificates can shorten the signed lifetime. The success message shows the actual UTC expiry. Existing visits retain their signed deadline. The field Agent checks the signed expiry against the workstation clock before starting.

The pilot dashboard shows an activity bar and the latest per-engine screening results for Update USB and Check out USB. The first unsuccessful required scanner stops the operation. A detection or error message requires review. Confirmed scanner reports create a persistent Dock hold. A hold blocks Dock operations on this installation. It cannot prevent access through Explorer. If publication stops after reservation, keep the USB at Dock for reconciliation. Existing visit files block new checkout.

### Automatic isolation and removal

By default the pilot records a hold only. To enable automatic remediation, configure Defender threat actions on a test Dock according to site policy. Under the existing 64-bit `HKLM\SOFTWARE\Policies\VaxDrive\UsbCheckout` key set `DefenderRemediation` to REG_DWORD 1 and restart Dock. Remove the value or set it to zero and restart to disable. Avoid creating this key on field machines solely for remediation because it also enables visit enforcement.

During **Update USB** or **Check out USB**, a recognized detection stops the operation. When Defender remediation is selected, Dock saves the hold before requesting a Defender custom scan of the original volume GUID with remediation enabled. This may change or remove files, including evidence. Leave the option off if your site requires forensic preservation. Defender policy decides the action. Dock does not move raw samples or delete paths taken from scanner output. After a successful request the detecting engine scans again within the original timeout. Review the outcome in **USB registrations** and verify the actual action in Defender Protection History. Keep the USB at Dock pending administrator review.

**ClamAV-only findings.** Configure the managed ClamAV paths and executable pin described above. In the same 64-bit `HKLM\SOFTWARE\Policies\VaxDrive\UsbScanning` key set `ClamIsolation` to REG_DWORD 1 and restart Dock. This setting works independently of Defender remediation. Environment-only scanner configuration cannot authorize file removal. Keep it off when preserving original media.

For a managed ClamAV detection during registered pilot processing, Dock first commits a hold. It considers up to 20 reported findings, opens regular files on the original volume exclusively, and sends the exact bytes to the pinned scanner for a second check. A matching detection triggers a Windows DPAPI CurrentUser archive in the Dock database. Dock verifies decryption and reads back the committed encrypted payload before requesting deletion through the same file handle. Afterward it checks for removal and requests a ClamAV rescan. No outcome automatically releases the hold.

Automatic isolation covers nonempty files up to 16 MiB and archives their primary data stream only. Archive detections can isolate the whole container. Truncated, ambiguous, inaccessible, oversized and scan-limit findings may require endpoint intervention. After interruptions an archive can exist alongside the original file. Inspect the hold and vault before taking further action. Retain the original Dock Windows user profile for recovery. The `UsbIsolationVault` table links encrypted bytes to the hold, relative path, SHA-256 and UTC archive time. Recovery requires that user’s DPAPI context with the exact UTF-8 relative path as optional entropy. No restore button is provided. Never restore a sample to active media without security review.

For the optional live ClamAV test set `VAX_TEST_USB_ROOT` to a writable test drive root and `VAX_TEST_CLAMSCAN` to the absolute scanner executable path before running the Dock tests. The fixture creates a random file and a control file in a new folder, uses a temporary private test signature, verifies detection and removal, rescans and removes the fixture. It uses a digest in place of the Windows vault. The separate Windows test exercises DPAPI recovery and removal by handle with a simulated detection. An interrupted request or missing outcome means containment is unconfirmed.

### USB removal and the completion screen

Dock requests removal after code acknowledgement and final visit closure. Dismissing the code dialog leaves the visit issued and skips ejection. The Agent requests removal after writing and reading back the encrypted result and both receipt files. It closes its visit handles before requesting ejection.

VaxDrive matches the original Windows volume to a disk with one partition and one dedicated removable USB parent. It releases its probe handles, rechecks the mapping and asks Windows Plug and Play for safe removal. Confirmation requires an accepted request, an unused drive letter and a USB device that Windows reports as gone or held for ejection. Other outcomes stay unconfirmed. The app never forces a dismount, closes another program or ejects a hub.

Dock shows permission to unplug only in the confirmation dialog. Each confirmed ejection resets the detector's remembered connection. When Dock detects a returning or replacement VAXDRIVE, it dismisses any open success dialog and shows the next action for the current role. An earlier confirmation never applies after reconnection.

For a busy drive the application makes up to three attempts, waiting one second and then two seconds between attempts. Close open files, then select **Retry** in the Agent or **Retry ejection** in Dock. Each retry checks the original device again. An accepted request with delayed confirmation, denied access, a changed device or a shared disk requires manual review. See the [operator instructions](FieldOpsGuide.md#start-scan-on-an-enrolled-workstation).

**A successful scan can leave the drive mounted.** If the console closes or removal is unconfirmed, keep the drive connected, close open files and use Windows **Safely Remove Hardware**. Wait for confirmation. Do not repeat checkout or collection just to retry ejection.

An interactive `--start-scan` shows the current step and finishes with a Windows dialog. Read the heading and the removal instructions. **Scan saved. Ejection unconfirmed** means the files were verified but the drive still needs attention. If the dialog is unavailable, the console waits for acknowledgement. Other scan commands and redirected streams do not wait for a dialog. A private access code still requires an interactive console.

| Agent exit code | Meaning |
|---|---|
| 0 | Command succeeded. For a signed visit, the result was saved and removal confirmed. Help, version and legacy scans make no removal claim. |
| 1 | Collection failed or was canceled. Check existing files before deciding how to recover. |
| 2 | Invalid command or arguments. |
| 3 | The signed result was saved but ejection remains unconfirmed. Do not automatically rerun the scan. |

Each application records the UTC time, operation, outcome, step and numeric error or veto in `%LOCALAPPDATA%\VaxDrive\usb-removal.log` when local storage permits. It includes the attempt count after automatic retries. This per-user diagnostic log starts over at 256 KiB. It excludes account names, access codes, USB identifiers, process names and file paths. A failed log write leaves the Windows result unchanged. The log is separate from the evidence archive and audit outbox.

Before deployment, run both test projects on Windows. On disposable media, compare disabled and enabled policy using an approved harmless antivirus test file. Check that no visit is issued, the hold survives restart, the recorded outcome agrees with endpoint history and only an administrator can release after a clean rescan. Repeat with a busy drive, a second partition, a standard user, interrupted removal and a changed drive letter. Verify the archived result after reconnecting and confirm intermediate return steps never eject.


### Install the local Start Scan shortcut

Plant IT deploys the approved Authenticode-signed VaxAgent.exe to a protected Program Files directory through the site's software distribution process. Obtain the expected SHA-256 of the signed executable independently of the USB. From elevated PowerShell, run `build/InstallStartScanShortcut.ps1` with `-AgentPath` and `-ExpectedSha256` to create the all-users **VaxDrive Start Scan** shortcut. It points to the local Agent with `--start-scan`. The installer requires a valid signature and a matching release digest. Run the installer only from an approved local copy. Keep site application control enabled.

Before handing the shortcut to an operator, enroll the field workstation using the steps below. Keep its receipt-signing private key on that workstation and provision its public certificate and identity on the issuing Dock. Provision the issuer public certificate, definition recipient private key, Dock evidence recipient public certificate, trust policy and scanners as appropriate for their roles. Use the same approved employee identity or a site-managed mapping. Validate privileges on the target workstation.

Operators connect exactly one checked-out VAXDRIVE, open **VaxDrive Start Scan** from Start, enter the checkout code privately and wait for the result and removal status. The shortcut requires an enrolled, signed visit and refuses a drive override. Qualify first on a second disposable Windows workstation before proceeding to plant systems.

### Using a signed field visit

Configure the field PC with the same three UsbCheckout policy values as Dock. Install the issuer public certificate and the assigned workstation certificate with its signing private key in Local Machine Personal. Keep the issuer private key on Dock. Configure VAX2 evidence encryption and encrypted definition decryption separately as described above. A workstation with UsbCheckout policy requires an issued visit for both scan commands.

1. Choose **Check out USB** on Dock. Copy or record the four groups of four characters privately. Dock signs a digest tied to that visit and the registration certificate. Choose **I saved the code — eject USB** and wait for the removal result. Update Dock and Agent together before issuing new codes. Updated Agents also accept previously issued 32-character codes.
2. Open **VaxDrive Start Scan** or run the installed `VaxAgent.exe --start-scan` in an interactive console. The Agent checks the assigned workstation, employee, signature, registration digest, definition package and time window. Enter the code at the hidden prompt. Spaces, hyphens and letter case are ignored. Three failed entries lock the visit on that Windows profile across launches. Return locked visits and older visits without a code to Dock.
3. The pilot supports one assessment per visit. Expiry stops further collection. The Agent checks the deadline again before starting publication. Return the drive with the encrypted result and both receipt files. If writing is interrupted, preserve all files for review.
4. A detection hold blocks normal pilot operations on that Dock. In **USB registrations**, select the volume and choose **Review hold and rescan**. Follow the approved endpoint antivirus procedure to isolate affected files. Enter a review reason and confirm a fresh scan before release. Scanner output is bounded and only recognized findings are displayed. Ambiguous failures block the operation without claiming a detection.

The code gates Agent access. Physical drive access, offline clock integrity, cross-machine revocation and file-level containment depend on separate controls. Keep credentials and visit codes out of incident reports.

### Reconcile expired or completed visits

For a normal return, use **Update USB** or **Update or return USB** three times. First archive the verified encrypted result, then retire its verified USB copy, then confirm that all evidence is accounted for and close the visit. See the [return checklist](FieldOpsGuide.md#return-a-scanned-usb).

A held registration blocks visit reservation, publication, return and cleanup at the store layer until an authorized clean review. Unclassified Defender exit code 2 also creates a hold pending review; Dock does not automatically request remediation for this ambiguous result. Whole-volume Defender remediation is blocked while any protected application folder contains data; site security must handle those incidents with evidence preservation. Managed ClamAV isolation skips protected application folders (identity, definitions, verification, results and staged definitions), allowing site incident response to preserve signed evidence.

If a visit expires without any result, an administrator selects its active registration in **USB registrations**, enters a reconciliation reason and chooses **Reconcile expired empty visit**. Dock screens the USB and checks the exact original manifest and signature, an empty results folder and absence of recorded receipts. The reservation is closed with an audited reason. Existing evidence must follow the normal return route.

For a reconciled visit, select **Prepare returned USB**. Dock screens again, verifies archived evidence and exact metadata, records a cleanup intent, and retires only the verified copies by handle. An interrupted cleanup can resume. Extra or changed files block cleanup. Reuse requires a current registration certificate and signed package. **Update USB** verifies the staged files. It does not renew an expired certificate or package. The pilot has no in-place certificate replacement flow. Preserve existing records and refer expired media to the administrator.

### Field authorization and personal visits

Deploy the matching Dock and Agent builds together. New signed visits include an employee reference derived from the authenticated Dock Windows SID. On the assigned OT host the same SID is accepted, or site IT must configure an independently approved mapping from the signed reference to that employee's OT user SID under the 64-bit HKLM\SOFTWARE\Policies\VaxDrive\UsbCheckout\OperatorMappings key. Each REG_SZ value name is the employee reference (SHA-256 of UTF-8 "VaxDrive employee v1", a NUL byte, and the uppercase Dock SID); its value is the OT account SID. Historical visits without the reference can still be reconciled in Dock and require reissue before a new field scan.

The field collector checks the sole eligible removable VAXDRIVE, the signed layout and exact definition bytes, the assigned workstation, employee account and code. It runs the same read-only Defender and configured ClamAV screening before inventory. The local account has a durable failed-code counter (three failed attempts), used-sequence checkpoint and observed UTC time checkpoint, backed by monotonic elapsed time while running. The collector displays the remaining authorization time, rejects rollback beyond two seconds, cancels further collection at expiry and rechecks the signed files before beginning verified result publication. An interrupted collection consumes its local sequence; return the USB for reconciliation and reissue. Per-profile checkpoints require site protection against deletion, another profile or restoration. Host-wide tamper-resistant time and device enforcement remain field qualification requirements.

**My USB visits** shows the active employee's connected media status and signed personal visit history without exposing another employee's assignments. Historical name-only records remain accessible to authorized registry reviewers.
