# Field operations and pilot hold

**Current status: no production field procedure is approved by this repository review.** The compiled baseline excludes the active-probe surface, but packaged zero-egress behavior is not yet verified and trust controls remain incomplete. This guide replaces the earlier service-install and daily-monitoring instructions.

### Testing the USB pilot on Windows

1. Enroll the removable drive in Dock. Prepare the required directory layout and encrypted definitions, then provision the selected registration certificate as described in [setup](SETUP.md#pilot-usb-registration-certificates).
2. Select **Update USB**. For media without an open visit, choose **Yes** to screen and verify or **No** for screening only. Read the result before removing the drive. Verification alone does not issue a visit or confirm Windows ejection.
3. To issue a visit, use **Check out USB** and confirm the assigned workstation and configured time limit. Record the code privately and verify the UTC expiry. Press OK and wait for removal confirmation. After the field scan, read the Agent removal message. If either request fails, use Windows Safely Remove Hardware and wait for confirmation. If publication fails after reservation, keep the drive at Dock for reconciliation.
4. For an existing reserved visit, confirm the account and operation shown. Dock checks the returned receipts and archives the evidence. Review any pending cleanup and confirm closure only when all expected results are accounted for. Final closure also requests removal. When enabled, ClamAV isolation can archive a detected file on Dock and remove it from the USB. Keep any drive with a detection at Dock for administrator review even after a clean follow-up scan.

### Start Scan on an enrolled workstation

Open **VaxDrive Start Scan** from the workstation Start menu with exactly one checked-out VAXDRIVE attached. Enter the code at the private prompt. Spaces, hyphens and case are ignored. If Dock reports ejection unconfirmed, close open files and use Windows **Safely Remove Hardware**. The [setup guide](SETUP.md#install-the-local-start-scan-shortcut) covers IT installation. See [lab qualification](FIELD_QUALIFICATION.md) for the verified scope.

Before issuing a schema 2 definition pack that includes V-prefixed numeric matching, verify that the portable Agent supports definition schema 2. Older Agents reject such a pack and cannot provide a valid vulnerability assessment.

Before a pilot, engineering must supply the exact qualified artifact, supported host matrix, authorized collection profile, enrolled media/keys, recovery plan and completed [release gates](HardeningChecklist.md). The plant owner approves the execution window, privileges and stop conditions. Never bypass endpoint execution policy with HID emulation or install a service to make a portable collector run.

The intended qualified workflow is: prepare authenticated media on a trusted workstation; record asset and authorization; explicitly launch the local-only collector; review module outcomes; safely return evidence to the designated import workstation; verify provenance and completeness; assign reviewed actions; collect follow-up evidence after approved remediation. This workflow remains a release requirement.

Do not install `VaxDriveAgent`, use daemon R/S keys, or restart factory equipment to activate updates. Service installation has been retired. The replacement preparation script is only a non-destructive engineering-copy helper and explicitly produces no field approval. Network-free behavior must be demonstrated before using the baseline on a plant network.

On errors, record artifact/scan IDs, time, module status and the visible error without exposing keys. A token failure is not a reason to generate a replacement key on the target. A missing/expired pack means inventory-only/unavailable assessment, not a clean result. A stopped or incomplete scan does not authorize remediation.

Use the site's incident process and [IncidentRunbook](IncidentRunbook.md). Preserve evidence; operational isolation, reboot and repair decisions belong to authorized plant responders.
