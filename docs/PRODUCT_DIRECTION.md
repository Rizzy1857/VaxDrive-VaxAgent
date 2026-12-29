# Product direction and scope

See [current lab evidence](FIELD_QUALIFICATION.md) for the physical USB trial, the two-VM workflow and the remaining OT deployment gates.

Decision proposal, 2026-09-29. Implement through the gates in [ROADMAP](ROADMAP.md); this is not current functionality.

## Problem worth solving

Intermittently connected OT Windows machines need an evidence history that supports decisions between physical visits. A one-time CVE list loses value quickly and can mislead if product identity, patch state, collection failures, or advisory applicability are uncertain. The current design mixes a portable collector, an endpoint service, a network discovery tool, and a threat-hunting platform without completing their trust boundaries.

Make the core product an **offline asset evidence and remediation workflow**. Increase value by retaining better evidence and closing the review loop, before adding more invasive collection.

## Primary workflow

1. An analyst registers the site, asset, owner, criticality, authorized collection profile, and approved media on a trusted workstation.
2. An operator explicitly launches a bounded local collection during an approved window. Each collector reports success, partial, failed, skipped, unsupported, or timed out.
3. VaxDock validates the untrusted media and envelope before importing an immutable evidence snapshot. Unrecognized issuers require enrollment through a separate trusted process.
4. The analyst reviews asset identity and evidence-backed candidate exposures. Uncertain product mappings remain “needs review”; absence of findings is not absence of exposure.
5. Reviewed intelligence can reassess the stored inventory without revisiting the host. Preserve the original assessment alongside each later assessment and its intelligence version.
6. An owner records an approved action or time-limited exception. A later collection and reviewer confirmation verify the outcome; disappearance caused by a failed collector cannot resolve a finding.

## Core scope

| Capability | Value | Minimum acceptance evidence |
|---|---|---|
| Retained OS, patch, software, service, task and firmware observations | Reassessment and change detection | Round-trip all supported fields with source, timestamp, collector version and outcome |
| Stable asset registration and identity confidence | Avoid accidental asset merges | Reinstall, rename, missing BIOS serial and duplicate identifier fixtures; explicit merge review |
| Explainable exposure matching | Fewer misleading CVE lists | Vendor/product/version/patch evidence and advisory provenance for each match; unknown when evidence is insufficient |
| Baseline drift | Detect changed software, listeners and tasks between visits | Distinguish additions/removals from incomplete collection; retain both snapshots |
| Remediation ownership and verification | Make findings actionable | Owner, due date, rationale, approval reference, exception expiry, subsequent evidence and reviewer history |
| Freshness and coverage views | Show where knowledge is stale | Inventory age and intelligence age shown separately; failed collection never increases assurance |
| Controlled exports | Share actionable evidence | Escaped data, explicit provenance, assessment version and collection limitations |

Prioritization should display criticality, exposure evidence, advisory severity, evidence confidence and age separately. Any aggregate score must disclose its formula and inputs. USB history and process names are observations or review signals, not proof of insider activity or malware.

## Explicit exclusions for the next release

No service installation, autonomous HID launch, target-side NVD access, automatic patching, process-memory scanning, continuous monitoring, automatic self-update, or default active network discovery. Keep any future network assessment in a separate opt-in profile with explicit targets, traffic limits and plant validation. Do not claim XP support until a separately funded, isolated compatibility effort passes its own gates.

## Trust decision

The target host and transported data are untrusted. A host administrator can falsify observations and read secrets exposed to its process. Protect previous scans by giving the collector a Dock recipient public key and using a reviewed hybrid encryption envelope; keep the decryption private key off the target. If origin authentication is required, enroll a separate signing identity and define hardware support and revocation. A hardware signature still cannot attest to the truth of host-supplied inventory. Publisher signing keys for definitions and releases must never be distributed as verifier secrets.

Hardware-encrypted media protects locked storage. It does not establish “only the agent may write” on an unlocked host. Separate immutable distribution media from writable evidence storage where operationally feasible, and validate the actual hardware arrangement before promising protection.

## Success measures

Measure complete evidence round-trips; reviewed-match precision/recall against an adjudicated fixture set; percentage of assets with recent evidence; expired exceptions resurfacing; time from import to assigned action; and verified remediation closure. Record collection duration, peak memory, CPU, I/O and endpoint impact on representative hardware. Set numerical performance budgets before implementation and publish measured results; do not retain the unsupported “90 seconds flat” promise.

Discovery to validate with operators: minimum necessary evidence, allowed execution privileges and windows, asset identity conventions, acceptable retention, and which remediation decisions currently require repeat visits. These questions refine the roadmap; they do not delay fixing the confirmed trust defects.
