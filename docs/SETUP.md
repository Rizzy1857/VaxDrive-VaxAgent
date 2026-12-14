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

After Windows group checks succeed, Dock displays the current Windows account before opening its database. Choose **Continue** to open the dashboard or **Cancel** to close Dock. To use a different account, switch users in Windows and reopen Dock.

Managed Dock closes when Windows reports a session lock, sign-out, or disconnect. Reopen Dock after signing in or unlocking Windows. Dock checks group membership again before showing the account confirmation. Administrators and auditors can open **Recent sign-ins** to view the last 100 confirmed sign-ins in the local Dock database. Each entry records the Windows account and UTC confirmation time. **Sign out of Dock** closes the app and leaves the Windows account signed in. Recent sign-ins shows the end time and reason when Dock can record a normal shutdown. An abrupt termination can leave those fields blank.

The Publisher grant is separate from the Administrator role and requires an additional Dock role to open the app. Managed mode checks access before opening the database, suppresses legacy automatic imports and gates dashboard actions by role. Use a single approved site database for this stage. For USB returns, Dock displays the current account in the confirmation dialog and checks the current Windows session and media permissions again before processing screened evidence. This confirmation uses the existing Windows session. Site-scoped data access, account management, fresh credential prompts and session expiry remain open.
