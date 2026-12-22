# NVD review roadmap

15 December 2026 · M5 definition publishing and M7 assessment quality

## Goal

Let a publisher select a product used at the site, review proposed affected versions together, and sign a pack whose matches the Agent can reproduce offline. Keep manual entry available for exceptions. Dock owns online updates. Keep workstation and site inventory local.

## Baseline

The 15 December candidate at 06:03 UTC contains 355 CVEs. These counts describe saved suggestions, not verified applicability.

| Saved suggestions | CVEs | Next action |
|---|---:|---|
| Single product with version bounds | 24 | Compare against installed names and advisory |
| Single product without usable bounds | 24 | Look for structured version data |
| Multiple choices with at least one bounded option | 64 | Match options against local inventory |
| Multiple choices without usable bounds | 24 | Review version scheme or platform |
| No saved product | 219 | Refresh original data and classify why |

The 24 fully populated rows represent 6.8% of the download. Another 64 rows offer a bounded choice. Neither count measures accuracy. The cache omits enough original data that the cause of each blank cannot be inferred reliably.

## Implementation progress (22 December 2026)

The candidate sync now retains per-download raw snapshots, refreshes saved IDs from earlier cache formats, splits historical gaps into 90-day windows, rejects incomplete responses and preserves prior data on failure. Offline rebuilding preserves the download checkpoint. The review screen shows missing-data diagnostics, vendor-scoped products, separate candidate ranges and the affected CVEs before an alias change. Rows requiring individual review are excluded from bulk selection. Synthetic Windows fixtures cover interrupted refresh, deterministic rebuilding, historical windows and distinct vendor/range choices. Live reconciliation of the saved baseline remains to be qualified.

CNA review now accepts a matching published CVE JSON 5 file from the official CVE List. Imported bytes and their SHA-256 digest are retained locally. The screen shows explicit affected and unaffected entries, distinguishes CNA and NVD suggestions, and requires individual review notes before signing. Unhandled version schemes, conditions, status changes and overlapping ranges remain manual. The assessment preview reads the latest receipt-verified encrypted software inventory for up to 50 devices, compares the selected software rules with the checkpointed prior pack using the Agent matcher, and shows additions, removals, unsupported versions and unavailable records. The preview does not change the installed pack or assessment. Live baseline reconciliation, broader version semantics, and measured accuracy remain open. The existing signed definition format is preserved. Synthetic Windows tests verify exclusive and inclusive boundaries, archived inventory comparison and the actual Agent after signing and encrypting a reviewed pack. Live accuracy measurement and field qualification remain outstanding.

## Delivery order

### 1. Refresh existing records and diagnose gaps

- Re-fetch the 355 IDs in supported batches using the [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities). Offer a one-time refresh for older caches. An incremental sync alone skips unchanged CVEs when the parser improves.
- Store source modification time, configuration trees, affected criteria, reference tags and parser version in a separate local cache. Rebuild suggestions offline. Keep the signed pack size limit independent of the download size.
- Record a reason for every missing suggestion. Distinguish missing source data, unsupported firmware or OS, platform dependencies, nonnumeric versions, multiple choices and incomplete downloads.
- Page historical gaps in bounded intervals after long outages. Advance the checkpoint only after every page is stored. Preserve the last usable snapshot on failure and reconcile rejected records.

**Exit check** Every baseline ID has a recorded outcome. Reprocessing the same snapshot produces identical suggestions. An interrupted refresh resumes without dropping candidates or overwriting drafts.

### 2. Review by product

- Start with a user-selected product list or the latest verified local software inventory. Match vendor and product using curated aliases and [NVD product identifiers](https://nvd.nist.gov/developers/products). Keep broad vendor searches as discovery inputs.
- Show matching CVEs grouped by product, with source, affected range and reason for each suggestion. Let the reviewer correct a product mapping once and preview every affected row before saving it.
- Preserve separate ranges for the same CVE. Keep platform conditions, exclusions and uncertain matches in the review queue. Never infer a shared range from a common vendor or automatically select rules for signing.

**Exit check** A fixture with two products sharing a vendor, disjoint ranges and a conditional OS dependency produces no cross-product matches. Changing an alias invalidates affected approvals and preserves unrelated drafts.

### 3. Fill gaps from structured advisories

- Use the issuing organization's affected-product records from the [CVE JSON format](https://cveproject.github.io/cve-schema/schema/docs/). Preserve affected and unaffected status, version scheme, boundaries and evidence links. Show conflicting sources side by side.
- Display the source of each suggestion. Keep a generic NVD link distinct from a vendor advisory. Route unsupported version schemes and conditional records to manual review.

**Exit check** Verify exact, inclusive, exclusive and open ranges against known examples. A fixed release stays outside the affected range. Unresolved conflicts cannot enter bulk approval.

### 4. Verify and publish

- Preview the proposed pack against retained inventory. Show added and removed findings, unsupported versions, and changes from the previous pack. Keep the original assessment intact.
- Version the rule format before shipping new semantics. Require compatible Agents or reject the pack explicitly. Compare the preview with the real Agent using the same fixtures and a signed encrypted round trip.
- Report suggestion coverage, reviewed accuracy, false matches, missed affected versions and manual edits per product. Compare against the same baseline and a separate sample of newer CVEs.

**Exit check** Require agreement on every reviewed boundary fixture and investigate every unexpected match before rollout. Keep existing publishing available while qualifying the new flow. Physical USB checkout stays in M9.
