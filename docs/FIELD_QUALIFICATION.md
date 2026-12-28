# Windows field qualification

## 28 December 2026 lab result

One physical USB completed enrollment, signed checkout, scan, encrypted return, archive verification, USB result cleanup and visit closure on a single Windows lab machine. The Agent used the 16-character checkout code and a signed synthetic schema 2 definition package. The encrypted result matched its signed receipt. Dock exported a findings CSV with zero rows for that synthetic assessment.

The first scan exposed a Windows extended-volume-path fault during result publication. A fresh visit with the corrected Agent successfully published the encrypted result and receipt. After closure, the USB was observed unmounted. Independent Windows confirmation of safe ejection was not captured.

The local Start Scan entry point passed the Agent test suite and rejected the no-media and drive-override cases in the packaged engineering build. The physical drill used the explicit console command. The signed Start menu shortcut still requires an installation test.

## Next acceptance gates

1. Plant IT approves the host, privileges, software release, independently supplied digest and endpoint policies. Install the site's signed local Agent and enroll a second disposable Windows workstation. Follow [workstation setup](SETUP.md#install-the-local-start-scan-shortcut).
2. Issue a fresh visit for that workstation. Verify a wrong-workstation rejection and a successful assigned-workstation scan through Start Scan. Keep visit codes private and keep the USB data-only.
3. Verify signed receipt and archive read-back on Dock, cleanup, closure and Windows-confirmed ejection. Record scope and results against the [qualification gates](DELIVERY_PLAN.md#m9--hardware-windows-and-field-qualification).

The same-host lab result supports a lab demonstration. A production OT deployment still requires site acceptance and a qualified signed build.
