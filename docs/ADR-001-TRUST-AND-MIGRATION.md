# ADR-001: Evidence, definition and release trust

**Status:** accepted design; implementation incomplete  
**Date:** 2026-09-29  
**Roadmap:** work package 2; audit A01–A03, A08, A13–A15

## Decision

Use separate keys for separate trust statements:

- A **Dock recipient encryption key** protects evidence confidentiality. Dock generates and retains the private key; an approved collector bundle receives only the public key.
- A **definition publisher signing key** authenticates reviewed definition snapshots. The offline signing private key never ships. Collector and Dock receive pinned public keys through the signed application release.
- A **release publisher signing identity** authenticates executables and release manifests. It is independent of evidence and definition keys.
- An optional future **collector issuer signing key** can identify an enrolled device or operator. It cannot attest that an untrusted Windows host reported truthful observations.

Do not use one HMAC secret for publishing and verification. Do not accept a trust root supplied beside the object it authenticates. Hardware-encrypted media is storage protection, not issuer enrollment.

## VAX2 evidence envelope

The opt-in VAX2 writer and Dock reader implement recipient encryption. Dock records `vax2-recipient-only` provenance. The production issuer signing and enforcement described below remain design work. See [certificate enrollment](SETUP.md#vax2-recipient-certificate-enrollment).

The target hybrid envelope uses these steps:

1. Generate a random 256-bit content-encryption key and 96-bit nonce per evidence file.
2. Encrypt canonical evidence bytes with AES-256-GCM.
3. Wrap the content key to the enrolled Dock recipient public key. The initial interoperable profile is RSA-OAEP-SHA256 with a 3072-bit or stronger RSA key. A later algorithm requires a new profile identifier, not reinterpretation.
4. Authenticate envelope metadata as AES-GCM associated data: magic/version, profile, recipient key ID, optional issuer key ID, evidence schema version, collector build identity, ciphertext length and content hash algorithm.
5. If origin identification is enabled, sign the complete envelope excluding the signature field with the enrolled issuer key. Unknown, revoked or ambiguous issuer IDs fail closed.

The Dock private key lives in OS-protected user/machine key storage on the designated analyst workstation, with an encrypted offline recovery export under dual control. Rotation creates a new recipient ID; readers retain explicitly approved old private keys for the retention period. Revocation stops new imports for an issuer but does not rewrite historical evidence.

## Definition contract

A definition snapshot consists of exact UTF-8 JSON bytes and a detached signature envelope containing signature format version, definition schema version, publisher key ID, algorithm, monotonically increasing sequence, issued time, optional expiry and Base64 signature. The first profile uses ECDSA P-256 with SHA-256 and IEEE-P1363 signature encoding, supported by .NET 8.

Every consumer uses the same validation library and limits. It verifies the pinned publisher key before deserialization, then validates required fields, counts, string bounds, remediation references and timestamps. A lower sequence than the last accepted sequence is rejected unless a separately recorded recovery authorization permits rollback. An invalid, missing, expired or unsupported pack yields `assessment unavailable`; it never yields a clean assessment.

Connected NVD retrieval produces untrusted source material. A reviewed mapping pipeline creates the signable definition snapshot. The NVD downloader does not possess the definition publisher private key and cannot publish directly to collectors.

## VAX1 migration

Dock reads VAX1 through a bounded legacy reader. The default Agent `--scan` still writes VAX1 during the migration. The reader verifies its existing HMAC before decrypting but assigns `legacy-self-keyed-vax1` trust because the key is supplied by the same media. It enforces file/tree/time/schema limits, records the source content hash and never self-enrolls that media or issuer.

Historical VAX1 evidence remains immutable and visibly low-trust. Import does not convert it to VAX2 or relabel it. Reassessment may use it with an analyst warning, but it cannot establish issuer provenance. VAX1 writing ends when VAX2 fixtures and key recovery pass qualification. VAX1 reading can be retired only after the retention/migration owner approves it.

## Import and storage policy

Before allocating or parsing, Dock limits files, directory entries, depth, bytes and total elapsed time; rejects reparse points and paths outside the results root; supports cancellation; and checks for file growth/shrinkage during read. Authenticated plaintext then passes strict required-property and semantic bounds. Import records envelope profile/trust, evidence schema, source hash and source filename.

Dock storage uses protected application-data paths and operation-scoped SQLite connections. If application-level encryption is required, use a qualified SQLCipher-compatible provider and prove that database, WAL, backups and recovery fail without the key. A successful `PRAGMA key` alone is not evidence of encryption.

## Required fixtures before VAX2 replaces VAX1 writing

- Golden VAX2 encrypt/decrypt fixture and canonical associated-data bytes.
- Wrong recipient, unknown recipient, tampered metadata/ciphertext/tag and truncated-length cases.
- Issuer valid, unknown, revoked, wrong-key and missing-signature cases for each configured policy.
- Recipient rotation, lost primary key and offline recovery restoration.
- Definition valid, tampered, wrong-key, malformed, oversized, expired and rollback cases.
- VAX1 valid/tampered/oversized/malformed migration fixtures that preserve low-trust provenance.

## Consequences

The collector can protect previous evidence without holding Dock's decryption secret. Definition/release publisher secrets stay offline. A compromised target can still lie about its local state or alter the collector process; the envelope protects transport and provenance claims only. Deployments must manage key recovery and signed-release distribution before field use.
