# Windows field qualification

## 31 December 2026 USB removal and scan completion

### Physical drive

A Windows 11 Home VM received a single-partition exFAT SanDisk Cruzer Blade via USB passthrough. The drive contained an older expired visit. The test harness used the application's removal code to identify the drive and request ejection. It did not provision the drive, issue a visit, run an assessment or remove evidence.

With a read handle open on the existing manifest, Windows refused removal (code 23, veto 6). The volume stayed accessible. After the handle closed, retry succeeded. Windows reported the device held for ejection, released the drive letter and no longer listed the USB disk. All eight application files matched their original SHA-256 hashes when checked again on the host. The host then safely ejected the drive.

After an initial development trial with shorter pauses, the lab rebuilt the harness with the three removal source files from `3a01bda`. The Windows and Git file hashes matched. Four further trials covered both a standard employee account and Windows SYSTEM. Windows reported the standard account in the Users group at medium integrity, without Administrators membership.

| Windows account | No open file | Manifest held open for reading | After closing the file |
|---|---|---|---|
| Standard user | Confirmed on the first request | Three refusals over 3.080 seconds | Retry confirmed removal |
| SYSTEM | Confirmed on the first request | Three refusals over 3.101 seconds | Retry confirmed removal |

The test used a noninteractive process on the physical drive. The interactive completion screens below used virtual media. The operator must check each new connection separately. The host mounted the physical drive again during the lab session. All eight original application files still matched their hashes at the end of the trials, before the host's final safe ejection.

### Two-machine workflow

Two offline Windows 11 Pro ARM64 guests used a single 512 MiB removable exFAT image attached to one guest at a time. Dock issued four signed scan visits with a two-hour limit. The field guest used a locally installed Agent, disposable signing trust and synthetic definitions. Dock used an administrator account with its application role changed between registration and employee returns. The field tests after visit 1 used a separate Windows account with standard user privileges.

| Visit | Exercise | Observed result |
|---|---|---|
| 1 · Development build | Held a file open at checkout, after scanning via the installed shortcut and at final closure. | All three handoffs reported busy. Closing the file and retrying ejection worked each time. The encrypted result and both receipt files were unchanged. |
| 2 · Development build | Started the installed Agent as a standard user. | A short-lived Windows refusal outlasted the initial retry window. The employee selected **Retry**, Windows confirmed removal and the Agent returned 0. This prompted the longer retry delays. |
| 3 · Final Agent | Started the signed Agent as the same standard user without deliberately holding a file. | All nine checks completed. The second automatic attempt succeeded. The confirmation remained on screen until dismissed and the Agent returned 0. |
| 4 · Final Agent | Held a file open on both machines. Canceled code entry, then started the scan. Closed the busy warning after three refused attempts. | Cancellation returned 1 and preserved all three attempts. The completed scan returned 3. After the file closed, Windows shell ejection worked. Dock imported the original files after a restart and a software update. |

Every scan reported nine of nine checks completed. Windows confirmed removal on all four checkouts and all four final closures, including explicit retries. Dock requested no ejection at the intermediate archive and result removal steps. A separate read-only database check compared each archived encrypted result with its indexed digest. The encrypted result, receipt and signature matched the USB hashes for all four visits. The lab recorded four scans, four local audit events and four closures with evidence. SQLite integrity and foreign keys passed.

### Reconnection and replacement

During the fourth return, the dashboard displayed the earlier permission to unplug alongside a new USB detection. The final Dock update confines that instruction to a live dialog and resets detection after confirmation. The fourth visit survived the update. With a file open, the corrected Dock recorded closure and reported ejection unconfirmed. Releasing the file and retrying succeeded. Reconnecting the USB on the same drive letter while the success dialog was still open dismissed that dialog and prompted the employee to keep the drive connected.

A fifth checkout used a one-minute limit. The visit had already expired when Windows confirmed ejection. Ejection leaves the original expiry unchanged. With that confirmation still open, the lab inserted a different read-only disk labeled VAXDRIVE. Dock dismissed the confirmation, asked the operator to keep the new drive connected and rejected checkout because the replacement was unregistered. The replacement image retained its original SHA-256 hash.

The original USB returned with no scan. After screening and a recorded reason, Dock showed **Expired - no evidence**. A separate **Prepare returned USB** action cleared the verified closed-visit metadata. The final database contained five closures, five completed metadata cleanups, four signed scans and four local import events. All 12 archived file hashes still matched. The removable drive had no remaining result files.

An outdated managed ClamAV database blocked lab preparation. The lab installed a fresh signed daily database before checkout. Separate checks covered missing media, two drives with the same label, a disk with two partitions, canceled code entry and an unassigned Windows user. None of these cases produced permission to unplug.

### Release checks

The .NET 10.0.405 Windows Release build had 42 warnings and zero errors. All 78 Agent and 160 Dock tests passed, with no skips. This includes the optional live ClamAV fixture using a temporary test signature. The Windows CLI returned 0 for help and version, 1 for missing media, and 2 for an invalid command or a drive override. The NuGet advisory check reported no known vulnerable packages in the configured source at test time. A second check verified every listed file size and SHA-256 hash in the unsigned engineering bundles, covering 2 collector files and 404 Dock files.

### Limits

The VM tests used engineering builds and temporary signing trust. The physical USB test covered removal only. The site still needs a complete checkout, scan and return across two approved physical PCs, including driver behavior, certificate access under employee permissions and current endpoint policies. The administrator dashboard can clip at 800 × 600. The dedicated removal dialog and the maximized employee view were readable at that resolution. Ejection provides no protection against opening the drive on a later connection.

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
2. On the approved PCs, repeat normal and busy removal after checkout, scanning and closure. Leave a Dock confirmation open and reconnect the same drive, then test a replacement. Check that no stale permission to unplug is displayed, that every retry preserves the original files and that the Windows fallback works under site policy.
3. Qualify physical locking, offline expiry, certificate renewal, quarantine recovery, session closure after shutdown and cloud delivery separately. Record the evidence against the [field gates](DELIVERY_PLAN.md#m9--hardware-windows-and-field-qualification) before plant deployment.
