# Evidence and incident handling

For the normal return and ejection paths, see the [field guide](FieldOpsGuide.md). Preserve the USB and Dock archive when a scan or cleanup fails.

This replaces earlier instructions that assumed working YARA, self-update and hardware integrations. Those capabilities are not established by the source audit. Follow the plant's approved incident and safety procedures; this tool does not authorize a reboot, network isolation, patch or process termination.

| Event | Immediate handling | Interpretation and escalation |
|---|---|---|
| Result/definition/signature failure | Stop accepting the affected material; preserve original bytes, hash, source, timestamp and error in controlled storage | Could be corruption, wrong key, interrupted transfer or tampering. Escalate to the analyst/security owner; do not assert host compromise from this signal alone |
| Suspected compromised media or exposed key | Suspend its use and enrollment; preserve evidence and affected artifact IDs | Security owner assesses exposure, rotates/revokes used keys and identifies affected scans/bundles. Do not auto-provision a substitute key |
| Collector hang or unexpected traffic | Use approved stop procedure and notify the plant operator; record module/profile and observed impact | Do not rerun repeatedly on production equipment. Reproduce on a lab clone before release |
| CVE/process/USB observation | Preserve evidence and source/advisory version; request analyst review | Name matches and historical USB entries do not prove malware or insider behavior. Validate applicability before assigning action |
| Intelligence severity change | Record old/new source snapshots and reassessment outcome | A score change alone does not establish exploitation or justify emergency patching |
| Failed import or database migration | Preserve source files and logs; stop destructive retries and use tested backup/recovery | Confirm whether transaction committed; never delete source evidence merely because an import was attempted |

Do not delete suspected tampered update files as an initial response. Do not open untrusted HTML/CSV artifacts in ordinary analyst applications until safe rendering/export controls are verified. Document custody and retention under site policy. Minimize personal/sensitive host data in incident notes and exclude credentials.

Recovery requires a known authenticated release, reviewed keys/enrollment, a tested data restore and the responsible owner's approval. Record what was restored and which historical evidence remains trustworthy or uncertain. A successful rerun cannot establish that a host is malware-free.
