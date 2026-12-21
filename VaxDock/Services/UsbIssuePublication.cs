using System.IO;
using System.Security.Cryptography;
using VaxDrive.Shared.Usb;
using VaxDrive.Shared.Definitions;
using VaxDrive.VaxDock.Data;

namespace VaxDrive.VaxDock.Services;

// The screened target owns volume checks and exclusive, durable file creation.
internal interface IUsbIssueTarget
{
    string VolumePath { get; }
    void ConfirmSelectionAndLayout();
    byte[] ReadRegistration();
    UsbDefinitionInventory VerifyDefinitions(DateTimeOffset now);
    byte[]? ReadVerificationFile(string name, int maximumLength);
    void PublishNewVerificationFile(string name, ReadOnlySpan<byte> bytes);
}

internal static class UsbIssuePublication
{
    internal static void Publish(UsbVisitStore store, IUsbIssueTarget target, Guid mediaId,
        Guid workstationId, SignedUsbRecord record, ECDsa issuer, ECDsa workstation,
        ECDsa registrationAuthority, TimeProvider clock, CancellationToken token)
    {
        const string manifest = "manifest.json";
        const string signature = "manifest.sig";
        string volume = target.VolumePath;
        string authorityDigest = SignedUsbRecords.KeyDigest(registrationAuthority);
        if (authorityDigest == SignedUsbRecords.KeyDigest(issuer) ||
            authorityDigest == SignedUsbRecords.KeyDigest(workstation))
            throw new InvalidDataException("Registration requires a separate authority key.");
        byte[]? confirmedRegistration = null;
        var issue = SignedUsbRecords.VerifyIssue(record.Payload, record.Signature, issuer,
            mediaId, 1, clock.GetUtcNow());
        if (issue.Version != 2 || issue.WorkstationId != workstationId ||
            !string.Equals(issue.WorkstationKeyDigest, SignedUsbRecords.KeyDigest(workstation),
                StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The issue does not authorize this workstation.");

        void ConfirmReservation()
        {
            token.ThrowIfCancellationRequested();
            target.ConfirmSelectionAndLayout();
            var visit = store.RequireUnstartedReservation(volume);
            if (target.VolumePath != volume || visit.Id != issue.VisitId ||
                !visit.Issue.AsSpan().SequenceEqual(record.Payload) ||
                !visit.Signature.AsSpan().SequenceEqual(record.Signature))
                throw new InvalidDataException("The selected volume has no matching active reservation.");
            var now = clock.GetUtcNow();
            if (now < issue.IssuedAt || now >= issue.ExpiresAt)
                throw new InvalidDataException("The issue is outside its validity window.");
            byte[] registration = target.ReadRegistration();
            SignedUsbRecords.VerifyRegistration(registration, registrationAuthority, mediaId, volume, now, issue.ExpiresAt);
            if (issue.RegistrationDigest is not null &&
                issue.RegistrationDigest != Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(registration)))
                throw new InvalidDataException("The registration changed during checkout.");
            confirmedRegistration ??= registration.ToArray();
            if (!registration.AsSpan().SequenceEqual(confirmedRegistration))
                throw new InvalidDataException("Registration changed during publication.");
        }

        void VerifyDefinitions()
        {
            var inventory = target.VerifyDefinitions(clock.GetUtcNow());
            if (inventory.Database != issue.Database || inventory.PackVersion != issue.DatabaseVersion ||
                inventory.ExpiresAt < issue.ExpiresAt)
                throw new InvalidDataException("Staged definitions differ from the signed inventory.");
            store.AcceptVerifiedDefinitions(inventory);
        }

        bool Present(string name, byte[] expected)
        {
            byte[]? current = target.ReadVerificationFile(name, expected.Length);
            if (current is null)
                return false;
            if (!current.AsSpan().SequenceEqual(expected))
                throw new InvalidDataException($"Conflicting USB verification file {name}.");
            return true;
        }

        ConfirmReservation();
        VerifyDefinitions();
        bool hasManifest = Present(manifest, record.Payload);
        bool hasSignature = Present(signature, record.Signature);
        if (!hasManifest)
        {
            if (hasSignature)
                throw new InvalidDataException("An orphaned issue signature requires reconciliation.");
            ConfirmReservation();
            target.PublishNewVerificationFile(manifest, record.Payload);
        }

        ConfirmReservation();
        if (!Present(manifest, record.Payload))
            throw new IOException("The published manifest could not be read back.");
        VerifyDefinitions();
        ConfirmReservation();
        if (!hasSignature)
            target.PublishNewVerificationFile(signature, record.Signature);

        ConfirmReservation();
        if (!Present(manifest, record.Payload) || !Present(signature, record.Signature))
            throw new IOException("The published issue could not be read back.");
        VerifyDefinitions();
        ConfirmReservation();
    }
}
