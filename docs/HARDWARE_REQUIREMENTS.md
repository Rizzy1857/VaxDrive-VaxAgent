# Hardware and platform qualification

The [Windows lab trials](FIELD_QUALIFICATION.md) include a physical USB passed through to Windows for a busy-drive ejection test and a virtual USB moved between two VMs. Repeat the full transfer on two approved physical PCs with a standard employee account.

Automatic removal requires Windows to identify one removable volume on a single-partition disk with a dedicated removable USB parent. Use Windows **Safely Remove Hardware** if the application cannot verify that layout. Wait for confirmation and never force a dismount. Verify the exact media model, driver and site policy together.

Current source targets `net10.0-windows` for both applications, with WPF in Dock. No XP/net35 build target exists. Windows 7/XP, particular HMI models and hardware token brands are **not qualified by this audit**. Specify and validate exact Windows edition/build, architecture, runtime, privileges and application versions before publishing a support matrix.

Development needs a disposable Windows workstation/VM with a compatible SDK. Qualified field operation additionally needs approved removable media, adequate writable evidence capacity, an analyst workstation with protected storage, and a tested recovery path. Capacity, RAM and duration requirements must come from measured representative workloads; historic arbitrary minimums are not qualification evidence.

An encrypted USB drive does not necessarily expose a cryptographic signing/derivation API. Current Kingston/IronKey adapters are stubs. Do not purchase hardware on the assumption that these integrations work. Confirm supported SDK, licensing, architectures, driver installation requirements, offline behavior and key non-exportability against a working prototype first.

The proposed baseline requires no packet-capture driver, HID emulator, OLED, or resident service. Existing PCAP paths need capture support on the machine running them, not merely on the Dock laptop; remove them from baseline or qualify separately. OS artifacts and any self-contained runtime extraction must be measured rather than described as zero footprint.

Media write protection must match the real layout: writable results and immutable engine/definitions cannot be guaranteed by an ordinary directory name or volume label. Validate hardware-enforced separation or use distinct distribution/evidence media.
