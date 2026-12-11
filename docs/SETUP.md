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

For runtime tests, use synthetic data, an isolated lab network and explicit test identities. The operator launcher no longer selects MOCK. Version and help do not initialize the scanner or hardware bootstrap. Double-clicking the executable with no arguments prints usage rather than scanning.

`scripts/build_release.ps1` creates separate unsigned engineering bundles under `artifacts/release`. It fails if expected executables are missing and does not copy `.env` or create placeholder native libraries. These bundles are not field releases; publisher signing and verification remain work package 2.

No Arduino/HID flashing or hardware-vendor SDK installation is required for the proposed baseline. Native packet capture is only relevant to existing network paths and must be excluded or separately qualified. See [hardware qualification](HARDWARE_REQUIREMENTS.md) for the supported-platform evidence required before a pilot.
