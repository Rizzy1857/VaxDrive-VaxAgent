# Release bundle contract

Managed Start Scan uses an independently signed local Agent and a data-only USB. This engineering bundle is for evaluation. See [workstation setup](SETUP.md#install-the-local-start-scan-shortcut).

Target release contract; the current scripts implement only a closed, hashed, explicitly unsigned engineering-bundle subset. See A14/A15 in [SECURITY_AUDIT](SECURITY_AUDIT.md). `MANIFEST OK` establishes internal hash-list generation, not publisher authenticity or field readiness.

One release pipeline must produce a clean, closed set of files. Separate collector distribution, Dock installation and writable evidence; choose one explicit layout and use it consistently in launcher, root resolver, packager and tests. No dummy DLLs, credentials, build caches or undeclared executables may ship.

The authenticated manifest must bind format version, release ID/version, target OS/architecture/profile, publisher key ID, minimum compatible reader, rollback sequence and each relative path, exact byte length and SHA-256 hash. Define exact signed bytes and signature encoding; sign with a publisher private key kept off media and endpoints. Pin/enroll trusted verification keys through a separate process with rotation and revocation policy.

Before use, verify publisher trust and signature, schema, all path rules, required/extra files, lengths, hashes and artifact signatures. Reject traversal, rooted/UNC paths, alternate streams, duplicate/case-colliding paths and reparse points. A hash list from the same untrusted source without authenticated provenance does not establish trust.

Preparation is now non-destructive: it accepts only a Windows-reported removable volume, verifies the engineering manifest before copying, creates a new versioned directory, refuses to overwrite it, and verifies copied files. It intentionally preserves a partial new directory on failure for inspection. This does not authenticate the unsigned manifest. Any future destructive provisioning is a separate, reviewed operation with positive disk identity/size/serial confirmation and boot/system disk rejection; never disable machine write-protection policy.

Release evidence includes artifact hashes, SBOM, license/native dependency inventory, test results, signing identity and verified operator procedure. No placeholder hashes in this document certify a release.
