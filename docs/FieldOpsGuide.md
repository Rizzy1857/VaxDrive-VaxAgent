# Field operations and pilot hold

**Current status: no production field procedure is approved by this repository review.** The compiled baseline excludes the active-probe surface, but packaged zero-egress behavior is not yet verified and trust controls remain incomplete. This guide replaces the earlier service-install and daily-monitoring instructions.

### Testing the USB pilot on Windows

1. Enroll the removable drive in Dock. Prepare the required directory layout and encrypted definitions, then provision the selected registration certificate as described in [setup](SETUP.md#pilot-usb-registration-certificates).
2. Select **Update USB**. For media without an open visit, choose **Yes** to screen and verify or **No** for screening only. Read the result before removing the drive. Verification alone does not issue a visit or confirm Windows ejection.
3. Choose **Check out USB**. Confirm the workstation and time limit. Save the code privately, check its UTC expiry, then select **I saved the code — eject USB**. Dismissing the dialog leaves the visit issued and skips the eject request. If you lose the code or publication fails, keep the drive at Dock for reconciliation.
4. Wait for **Windows confirmed ejection**. Follow this rule after checkout, scanning and final closure. If the drive is busy, close its files and choose **Retry ejection** in Dock or **Retry** in the Agent. This repeats only the removal request. If the warning remains or the window closes unexpectedly, keep the drive connected and use Windows **Safely Remove Hardware**. Wait for Windows confirmation before unplugging.

An ejection message applies to one connection. Close the final screen before inserting another USB. A reconnected drive needs a new confirmation before unplugging. Ejecting the drive does not extend the checkout time. If the visit expires while saving the code or waiting for removal, return the drive to Dock for reconciliation.

Keep any drive with a detection at Dock for administrator review even after a clean follow-up scan. When enabled, ClamAV isolation can archive a detected file on Dock and remove it from the USB.

### Start Scan on an enrolled workstation

Open **VaxDrive Start Scan** from the workstation Start menu with exactly one checked-out VAXDRIVE attached. Enter the code at the private prompt. Spaces, hyphens and case are ignored. Three incorrect entries lock that visit on the current Windows profile, including after a restart of the Agent. Return locked or expired media to Dock. The visit timer limits Agent use. It cannot lock files in Explorer.

Keep the drive connected while the Agent screens it, checks the definitions, runs workstation checks and verifies the files it saved. The final screen stays open until you close it. Read the scan result and the removal message separately.

| Message | What to do |
|---|---|
| Scan complete | The result and receipt were saved. Wait for removal confirmation and return the drive to Dock. The check count shows how much ran. It cannot certify that the workstation is clean. |
| Scan saved with incomplete checks | Return the saved result after safe removal. Tell the analyst that some checks did not complete. |
| Scan saved. Ejection unconfirmed | Keep the drive connected. If **Retry** is offered, close any open files and retry ejection. Follow the Windows removal steps above. Report any incomplete checks. |
| Scan stopped | Read which step failed and preserve any files. If screening failed, leave the drive's files closed and contact site security. Use Windows to request safe removal. |
| USB missing or changed | Check which drive is connected. Never assume a replacement drive was ejected. |

If Windows cannot confirm removal, leave the USB connected and contact site IT. Do not start a second scan, issue a second visit or delete files to resolve an ejection warning.

### Return a scanned USB

Use **Update or return USB** in the employee view or **Update USB** on the full dashboard. Check the displayed account and visit each time. A normal return requires three separate confirmations.

1. **Archive.** Dock verifies the receipt and saves the encrypted result. The USB copy remains.
2. **Retire the result.** Confirm the previously archived result before Dock removes its USB copy. Keep the receipt files in place.
3. **Close the visit.** Confirm all expected results are accounted for. Check **My USB visits** for the closed status and follow the removal guidance above.

Before reuse, an administrator selects **USB registrations → Prepare returned USB** to clear the verified visit metadata. If an expired visit has no evidence, follow [expired visit reconciliation](SETUP.md#reconcile-expired-or-completed-visits). Preserve any unexpected or incomplete files for review.

The [setup guide](SETUP.md#install-the-local-start-scan-shortcut) covers IT installation. See [lab qualification](FIELD_QUALIFICATION.md) for the verified scope.

Before issuing a schema 2 definition pack that includes V-prefixed numeric matching, verify that the portable Agent supports definition schema 2. Older Agents reject such a pack and cannot provide a valid vulnerability assessment.

Before a pilot, engineering must supply the exact qualified artifact, supported host matrix, authorized collection profile, enrolled media/keys, recovery plan and completed [release gates](HardeningChecklist.md). The plant owner approves the execution window, privileges and stop conditions. Never bypass endpoint execution policy with HID emulation or install a service to make a portable collector run.

The intended qualified workflow is: prepare authenticated media on a trusted workstation; record asset and authorization; explicitly launch the local-only collector; review module outcomes; safely return evidence to the designated import workstation; verify provenance and completeness; assign reviewed actions; collect follow-up evidence after approved remediation. This workflow remains a release requirement.

Do not install `VaxDriveAgent`, use daemon R/S keys, or restart factory equipment to activate updates. Service installation has been retired. The replacement preparation script is only a non-destructive engineering-copy helper and explicitly produces no field approval. Network-free behavior must be demonstrated before using the baseline on a plant network.

On errors, record artifact/scan IDs, time, module status and the visible error without exposing keys. A token failure is not a reason to generate a replacement key on the target. A missing/expired pack means inventory-only/unavailable assessment, not a clean result. A stopped or incomplete scan does not authorize remediation.

Use the site's incident process and [IncidentRunbook](IncidentRunbook.md). Preserve evidence; operational isolation, reboot and repair decisions belong to authorized plant responders.
