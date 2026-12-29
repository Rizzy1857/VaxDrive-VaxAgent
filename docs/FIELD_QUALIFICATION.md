# Windows field qualification

## 29 December 2026 two-machine trial

The lab tested commit `88e7020` with two separately provisioned Windows 11 Pro ARM64 VMs. One ran Dock and one ran the field Agent. The VMs ran offline, one at a time, using the same 512 MiB FAT32 removable USB image. Each held its own private keys. The field VM had a locally installed Agent signed with a disposable lab certificate. A test helper created a signed, encrypted schema 2 package with two synthetic software rules.

| Visit | Test | Result |
|---|---|---|
| 1 · 45 minutes | Installed the Start menu shortcut and scanned a synthetic software entry at V1.6. | One High finding. Dock verified and archived 81,857 encrypted bytes. |
| 2 · 1 minute | Dismissed the code dialog and let the visit expire. | Both the shortcut and CLI refused the scan. Windows could still list the folders. Dock required a reason to close the empty visit. |
| 3 · 45 minutes | Changed the entry to V2.6 and ran the signed Agent with `--start-scan`. | Only the Low rule matched. Dock rejected a copy with one changed byte and accepted the intact 81,858-byte result. |

Each visit had a distinct ID and code digest. The installer rejected an unsigned executable and an incorrect release digest. The Agent rejected a wrong workstation ID, an unmapped account, two matching drives, modified registration or definitions, an invalid signature, an unexpected file and a replay of a used visit. Three failed code entries locked that visit on the same Windows profile across launches.

Both configured scanners ran during the workflow. A missing ClamAV trust file blocked provisioning until the vendor files were restored. The optional live ClamAV test used harmless bytes and a temporary test signature. Physical-media quarantine with production endpoint policy remains open.

Dock recorded two complete scans, two local import events, three visit closures and three completed metadata cleanups. The damaged return produced no extra scan or import event. Both archived results and both receipts matched the USB copies byte for byte. SQLite integrity and foreign-key checks passed. Cloud delivery was outside the trial.

### Problems found and retested

- The first scan stored and exported `High` while the dashboard counted only `HIGH`. Case-insensitive comparisons now count the stored finding in both device and scan history queries. On a copy of the original database, the High filter retained the device and the at-risk count changed from zero to one.
- The USB registration window kept showing an overdue visit after reconciliation. Repeating the operation with the corrected build showed **Expired - no evidence** immediately.

### Windows Release verification

On .NET SDK 10.0.405 the original suite passed 181 tests. Four of five new severity cases failed against the original queries. With both corrections applied, all 60 Agent tests and 126 Dock tests passed, including the live ClamAV fixture. No tests were skipped.

The updated solution built with 42 warnings and zero errors. The NuGet advisory check reported no known vulnerable packages across the four projects at test time. File sizes and SHA-256 hashes matched the manifests for all 2 collector and 404 Dock files in the unsigned `win-x64` engineering bundles. The packaged Agent returned 0 for help and version, 1 for no connected media and 2 for an attempted drive override.

### Limits observed

Dock reported unconfirmed ejection on checkout and closure. The field drive stayed readable after both successful scans. The direct CLI returned zero alongside an ejection warning. The shortcut window closed before its final status could reliably be read. Manual Windows ejection removed the virtual volume. **Do not unplug based on a scan exit code or a disappearing drive letter.**

Test accounts had Windows administrator privileges even when limited to the Dock FieldEngineer role. Explicit sign-outs were recorded. One guest shutdown left a sign-in without a recorded end time. The administrator dashboard clipped at 800 × 600. The trial used engineering binaries, temporary trust and the Windows image's Defender definitions.

## 28 December 2026 lab result

One physical USB completed enrollment, signed checkout, scan, encrypted return, archive verification, USB result cleanup and visit closure on a single Windows lab machine. The Agent used the 16-character checkout code and a signed synthetic schema 2 definition package. The encrypted result matched its signed receipt. Dock exported a findings CSV with zero rows for that synthetic assessment.

The first scan exposed a Windows extended-volume-path fault during result publication. A fresh visit with the corrected Agent successfully published the encrypted result and receipt. After closure, the USB was observed unmounted. Independent Windows confirmation of safe ejection was not captured.

The local Start Scan entry point passed the Agent test suite and rejected the no-media and drive-override cases in the packaged engineering build. The physical drill used the explicit console command. The subsequent two-VM trial exercised the signed shortcut.

## Next acceptance gates

1. Repeat the [workstation setup](SETUP.md#install-the-local-start-scan-shortcut) on separate physical PCs with approved removable media, a site-signed build, a standard employee account and current endpoint policy. Include wrong-workstation and interrupted-return cases.
2. Keep the final Agent result visible to operators. Record scan and ejection outcomes separately. Capture Windows confirmation for normal and busy media after checkout, scan and closure.
3. Qualify physical locking, offline expiry, certificate renewal, quarantine recovery, session closure after shutdown and cloud delivery separately. Record the evidence against the [field gates](DELIVERY_PLAN.md#m9--hardware-windows-and-field-qualification) before plant deployment.
