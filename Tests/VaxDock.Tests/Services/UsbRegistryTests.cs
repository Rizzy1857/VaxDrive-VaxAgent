using System.IO;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using VaxDrive.Shared.Usb;
using VaxDrive.Shared.Definitions;
using Microsoft.Data.Sqlite;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class UsbRegistryTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("dock-registry-");
    private string Database => Path.Combine(_directory.FullName, "registry.db");

    private sealed class IssueTarget : IUsbIssueTarget
    {
        public string VolumePath => "volume";
        public byte[] Registration { get; set; } = [];
        public byte[] ReadRegistration() => Registration;
        public byte[]? Replacement { get; set; }
        public byte[] Definitions { get; set; } = [1];
        public Dictionary<string, byte[]> Files { get; } = new();
        public bool InterruptSigning { get; set; }
        public bool Connected { get; set; } = true;
        public void ConfirmSelectionAndLayout()
        {
            if (!Connected)
                throw new IOException("Fixture disconnected.");
        }
        private readonly DateTimeOffset _generated = DateTimeOffset.UtcNow;
        public UsbDefinitionInventory VerifyDefinitions(DateTimeOffset now) =>
            new(1, "fixture", "fixture", 1, _generated, _generated.AddDays(1),
                new("definitions.enc", Definitions.Length, Convert.ToHexString(SHA256.HashData(Definitions))));
        public byte[]? ReadVerificationFile(string name, int maximumLength) => Files.GetValueOrDefault(name);
        public void PublishNewVerificationFile(string name, ReadOnlySpan<byte> bytes)
        {
            if (InterruptSigning && name == "manifest.sig")
                throw new IOException("Fixture interrupted.");
            Files.Add(name, bytes.ToArray());
            if (Replacement is not null)
                Registration = Replacement;
        }
    }

    [Fact]
    public async Task DefinitionCheckpointSurvivesReopenAndCompetingUpdates()
    {
        var first = new UsbVisitStore(Database, DockSession.Engineering);
        var second = new UsbVisitStore(Database, DockSession.Engineering);
        var baseline = new IssueTarget().VerifyDefinitions(DateTimeOffset.UtcNow);
        first.AcceptVerifiedDefinitions(baseline);
        second.AcceptVerifiedDefinitions(baseline);
        Assert.Throws<InvalidDataException>(() => second.AcceptVerifiedDefinitions(baseline with
            { Database = baseline.Database with { Sha256 = new string('0', 64) } }));
        var newer = baseline with { Sequence = 3, PublisherKeyId = "replacement" };
        var intermediate = baseline with { Sequence = 2 };
        var lowerAttempt = Task.Run(() => Record.Exception(() => first.AcceptVerifiedDefinitions(intermediate)));
        await Task.WhenAll(lowerAttempt, Task.Run(() => second.AcceptVerifiedDefinitions(newer)));
        if (await lowerAttempt is { } error)
            Assert.IsType<InvalidDataException>(error);
        var reopened = new UsbVisitStore(Database, DockSession.Engineering);
        reopened.AcceptVerifiedDefinitions(newer);
        Assert.Throws<InvalidDataException>(() => reopened.AcceptVerifiedDefinitions(intermediate));
        Assert.Throws<InvalidDataException>(() => reopened.AcceptVerifiedDefinitions(baseline));
    }

    [Fact]
    public void PreflightUsesPublicKeyAndRejectsExistingIssueOrRevokedRegistration()
    {
        var registry = new UsbRegistry(Database, DockSession.Engineering);
        var target = new IssueTarget();
        Assert.Throws<InvalidDataException>(() => registry.ActiveMediaId(target.VolumePath));
        Assert.True(registry.Enroll(target.VolumePath, "Fixture"));
        var id = registry.ActiveMediaId(target.VolumePath);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Fixture", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var now = DateTimeOffset.UtcNow;
        using var signer = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(3));
        using var publicOnly = X509CertificateLoader.LoadCertificate(signer.RawData);
        string pin = signer.GetCertHashString(HashAlgorithmName.SHA256);
        target.Registration = UsbRegistrationAuthority.Sign([signer], pin, 1, id, target.VolumePath, now);
        DateTimeOffset Check() => UsbRegistrationAuthority.Verify([publicOnly], pin, id, target, now);
        Assert.Equal(now.AddDays(1), Check());
        Assert.Empty(target.Files);
        target.Files.Add("manifest.sig", [1]);
        Assert.Throws<InvalidDataException>(() => Check());
        Assert.True(registry.Retire(id.ToString("N"), "Revoked", "Fixture"));
        Assert.Throws<InvalidDataException>(() => registry.ActiveMediaId(target.VolumePath));
    }

    [Fact]
    public void PublicationRequiresMatchingReservationAndResumesAfterInterruption()
    {
        var registry = new UsbRegistry(Database, DockSession.Engineering);
        Assert.True(registry.Enroll("volume", "Asset"));
        string registration = Assert.Single(registry.List()).Id;
        var store = new UsbVisitStore(Database, DockSession.Engineering);
        using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var workstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var workstationId = Guid.NewGuid();
        var issue = new UsbIssue(2, Guid.ParseExact(registration, "N"), Guid.NewGuid(), 1,
            now, now.AddHours(1), "fixture", new("definitions.enc", 1, Convert.ToHexString(SHA256.HashData([1]))),
            workstationId, SignedUsbRecords.KeyDigest(workstation));
        var record = SignedUsbRecords.SignIssue(issue, issuer, now);
        var target = new IssueTarget();
        using var authority = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var certificate = new UsbRegistrationCertificate(1, issue.MediaId, target.VolumePath, now, now.AddDays(1));
        byte[] valid = SignedUsbRecords.SignRegistration(certificate, authority);
        void Publish() => UsbIssuePublication.Publish(store, target, issue.MediaId, workstationId,
            record, issuer, workstation, authority, TimeProvider.System, CancellationToken.None);

        Assert.Throws<InvalidDataException>(Publish);
        store.Reserve(registration, workstationId, record.Payload, record.Signature, issuer, workstation, now);
        foreach (byte[] invalid in new byte[][]
        {
            [], new byte[SignedUsbRecords.MaximumRegistrationBytes + 1], valid[..^1],
            SignedUsbRecords.SignRegistration(certificate, issuer),
            SignedUsbRecords.SignRegistration(certificate with { VolumePath = "other" }, authority),
            SignedUsbRecords.SignRegistration(certificate with { MediaId = Guid.NewGuid() }, authority),
            SignedUsbRecords.SignRegistration(certificate with { ExpiresAt = now.AddMinutes(5) }, authority),
            SignedUsbRecords.SignRegistration(certificate with { ValidFrom = now.AddHours(2) }, authority),
            SignedUsbRecords.SignRegistration(certificate with { ValidFrom = now.AddDays(-1), ExpiresAt = now }, authority)
        })
        {
            target.Registration = invalid;
            Assert.Throws<InvalidDataException>(Publish);
            Assert.Empty(target.Files);
        }
        target.Registration = valid;
        target.Definitions = [2];
        Assert.Throws<InvalidDataException>(Publish);
        Assert.Empty(target.Files);
        target.Definitions = [1];
        target.Replacement = SignedUsbRecords.SignRegistration(certificate with { ExpiresAt = now.AddDays(2) }, authority);
        Assert.Throws<InvalidDataException>(Publish);
        Assert.False(target.Files.ContainsKey("manifest.sig"));
        target.Replacement = null;
        target.Registration = valid;
        target.Files.Clear();
        target.InterruptSigning = true;
        Assert.Throws<IOException>(Publish);
        Assert.Equal(record.Payload, Assert.Single(target.Files).Value);
        target.InterruptSigning = false;
        target.Connected = false;
        Assert.Throws<IOException>(Publish);
        target.Connected = true;
        store = new UsbVisitStore(Database, DockSession.Engineering);
        Publish();
        Publish();
        Assert.Equal(record.Signature, target.Files["manifest.sig"]);
        target.Files["manifest.json"][0] ^= 1;
        Assert.Throws<InvalidDataException>(Publish);
        Assert.NotEqual(record.Payload, target.Files["manifest.json"]);
        target.Files.Clear();
        store.AcceptVerifiedDefinitions(target.VerifyDefinitions(now) with { Sequence = 2 });
        store = new UsbVisitStore(Database, DockSession.Engineering);
        var rollback = Assert.Throws<InvalidDataException>(Publish);
        Assert.Contains("checkpoint", rollback.Message);
        Assert.Empty(target.Files);
        Assert.True(registry.Retire(registration, "Revoked", "Fixture"));
        var revoked = Assert.Throws<InvalidDataException>(Publish);
        Assert.Contains("active reservation", revoked.Message);
        Assert.Empty(target.Files);
    }

    [Fact]
    public async Task CompetingSignedVisitsProduceOneReservation()
    {
        var registry = new UsbRegistry(Database, DockSession.Engineering);
        Assert.True(registry.Enroll("volume", "Asset"));
        string registration = Assert.Single(registry.List()).Id;
        var store = new UsbVisitStore(Database, DockSession.Engineering);
        using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var workstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var workstationId = Guid.NewGuid();
        var issue = new UsbIssue(2, Guid.ParseExact(registration, "N"), Guid.NewGuid(), 1,
            now, now.AddHours(1), "fixture", new("definitions.enc", 1, Convert.ToHexString(SHA256.HashData([1]))),
            workstationId, SignedUsbRecords.KeyDigest(workstation));
        var first = SignedUsbRecords.SignIssue(issue, issuer, now);
        var second = SignedUsbRecords.SignIssue(issue with { VisitId = Guid.NewGuid(), Sequence = 2 }, issuer, now);
        var issuerPublic = issuer.ExportParameters(false);
        var workstationPublic = workstation.ExportParameters(false);

        Guid? Reserve(SignedUsbRecord record)
        {
            using var trustedIssuer = ECDsa.Create(issuerPublic);
            using var enrolled = ECDsa.Create(workstationPublic);
            try
            {
                return store.Reserve(registration, workstationId, record.Payload, record.Signature,
                    trustedIssuer, enrolled, now).VisitId;
            }
            catch (InvalidDataException)
            {
                return null;
            }
        }

        var results = await Task.WhenAll(Task.Run(() => Reserve(first)), Task.Run(() => Reserve(second)));
        var winner = Assert.Single(results, id => id.HasValue);
        Assert.Equal(winner, store.FindReturnVisit("volume")?.Id);
        Assert.Single(store.RecentVisits(registration));
    }

    [Fact]
    public void FieldEngineerCannotEnrollOrRevoke()
    {
        var registry = new UsbRegistry(Database, DockSession.Engineering);
        Assert.True(registry.Enroll("original", "Asset"));
        var field = DockSession.FromRoles("operator", ["FieldEngineer"]);
        var restricted = new UsbRegistry(Database, field);
        string id = Assert.Single(registry.List()).Id;
        Assert.Throws<SecurityException>(() => restricted.Enroll("another", "New asset"));
        Assert.Throws<SecurityException>(() => restricted.Retire(id, "Revoked", "Test"));
        Assert.Equal("Active", Assert.Single(registry.List()).Status);
        var admin = DockSession.FromRoles("operator", ["Administrator"]);
        Assert.Throws<SecurityException>(() =>
            admin.VerifyManagedMediaAccess(field, DockPermission.ManageRegistration));
    }

    [Fact]
    public async Task ConcurrentEnrollmentAndRetirementRecordOnlyCommittedTransitions()
    {
        var registry = new UsbRegistry(Database, DockSession.Engineering);
        var other = new UsbRegistry(Database, DockSession.Engineering);
        bool[] enrolled = await Task.WhenAll(Task.Run(() => registry.Enroll("volume", "First")),
            Task.Run(() => other.Enroll("VOLUME", "Second")));
        Assert.Single(enrolled, success => success);
        string id = Assert.Single(registry.List()).Id;
        Assert.True(other.Retire(id, "Lost", "Overdue"));
        Assert.True(registry.Retire(id, "Revoked", "Confirmed loss"));
        Assert.False(other.Retire(id, "Lost", "Stale request"));
        Assert.False(other.Enroll("volume", "Retry"));
        Assert.Equal("Revoked", new UsbRegistry(Database, DockSession.Engineering).StatusFor("volume"));

        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Status, AccountName FROM UsbRegistrationHistory ORDER BY EventId";
        using var reader = command.ExecuteReader();
        foreach (string status in new[] { "Active", "Lost", "Revoked" })
        {
            Assert.True(reader.Read());
            Assert.Equal(status, reader.GetString(0));
            Assert.Equal(DockSession.Engineering.Name, reader.GetString(1));
        }
        Assert.False(reader.Read());
    }

    [Fact]
    public void MigrationPreservesUnknownActorAndHistoryFailureRollsBackStatus()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE UsbRegistrationHistory (EventId INTEGER PRIMARY KEY, MediaId TEXT,
                OccurredAt TEXT, Status TEXT, Reason TEXT);
            INSERT INTO UsbRegistrationHistory VALUES (1, 'legacy', '2025-01-01', 'Active', NULL);
            """;
        command.ExecuteNonQuery();
        var registry = new UsbRegistry(Database, DockSession.Engineering);
        command.CommandText = "SELECT AccountName FROM UsbRegistrationHistory WHERE EventId = 1";
        Assert.Equal(DBNull.Value, command.ExecuteScalar());
        Assert.True(registry.Enroll("volume", "Asset"));
        string id = Assert.Single(registry.List()).Id;
        command.CommandText = """
            CREATE TRIGGER fail_history BEFORE INSERT ON UsbRegistrationHistory
            BEGIN SELECT RAISE(ABORT, 'history unavailable'); END;
            """;
        command.ExecuteNonQuery();
        Assert.Throws<SqliteException>(() => registry.Retire(id, "Lost", "Test"));
        Assert.Equal("Active", registry.StatusFor("volume"));
    }

    [Fact]
    public void QuarantineBlocksDirectReservationAndReturnUntilReview()
    {
        var registry = new UsbRegistry(Database, DockSession.Engineering);
        Assert.True(registry.Enroll("volume", "Fixture"));
        string registration = Assert.Single(registry.List()).Id;
        var store = new UsbVisitStore(Database, DockSession.Engineering);
        using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var workstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var target = Guid.NewGuid();
        var issue = new UsbIssue(2, Guid.ParseExact(registration, "N"), Guid.NewGuid(), 1,
            now, now.AddHours(1), "fixture", new("definitions.enc", 1, Convert.ToHexString(SHA256.HashData([1]))),
            target, SignedUsbRecords.KeyDigest(workstation));
        var record = SignedUsbRecords.SignIssue(issue, issuer, now);
        var media = new DockMedia(@"E:\", "volume");
        registry.Hold(media, "fixture detection");
        Assert.Throws<InvalidDataException>(() =>
            store.Reserve(registration, target, record.Payload, record.Signature, issuer, workstation, now));
        var hold = registry.CurrentHold("volume")!.Value;
        registry.ReleaseReviewedHold("volume", hold.Id, "fixture clean review");
        store.Reserve(registration, target, record.Payload, record.Signature, issuer, workstation, now);
        registry.Hold(media, "second detection");
        Assert.Null(store.FindReturnVisit("volume"));
        Assert.Throws<InvalidDataException>(() =>
            store.Reserve(registration, target, record.Payload, record.Signature, issuer, workstation, now));
    }
    [Fact]
    public void ExpiredEmptyVisitRequiresAdministratorAndRetainsSignedMetadataForCleanup()
    {
        var registry = new UsbRegistry(Database, DockSession.Engineering);
        Assert.True(registry.Enroll("volume", "Fixture"));
        string registration = Assert.Single(registry.List()).Id;
        var store = new UsbVisitStore(Database, DockSession.Engineering);
        using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var workstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow.AddHours(-2);
        var workstationId = Guid.NewGuid();
        var issue = new UsbIssue(2, Guid.ParseExact(registration, "N"), Guid.NewGuid(), 1,
            now, now.AddHours(1), "fixture", new("definitions.enc", 1, Convert.ToHexString(SHA256.HashData([1]))),
            workstationId, SignedUsbRecords.KeyDigest(workstation));
        var record = SignedUsbRecords.SignIssue(issue, issuer, now);
        store.Reserve(registration, workstationId, record.Payload, record.Signature, issuer, workstation, now);
        var visit = Assert.IsType<UsbReturnVisit>(store.FindReturnVisit("volume"));
        Assert.Equal("Overdue - reconcile", Assert.Single(store.RecentVisits(registration)).Status);
        Assert.Throws<InvalidDataException>(() => store.CloseExpiredEmptyVisit("volume", visit, "Fixture", issue.ExpiresAt.AddTicks(-1)));
        var field = new UsbVisitStore(Database, DockSession.FromRoles("operator", ["FieldEngineer"]));
        Assert.Throws<SecurityException>(() => field.CloseExpiredEmptyVisit("volume", visit, "Fixture", issue.ExpiresAt));
        Assert.Throws<InvalidDataException>(() => store.CloseExpiredEmptyVisit("volume",
            visit with { Signature = [0] }, "Fixture", issue.ExpiresAt));
        store.CloseExpiredEmptyVisit("volume", visit, "Fixture", issue.ExpiresAt);
        Assert.Null(store.FindReturnVisit("volume"));
        Assert.Equal("Expired - no evidence", Assert.Single(store.RecentVisits(registration)).Status);
        var metadata = Assert.IsType<ClosedUsbMetadata>(store.ReadClosedMetadata("volume"));
        Assert.Equal(2, metadata.Files.Count);
        Assert.Equal(record.Payload, metadata.Files[Path.Combine("verification", "manifest.json")]);
        Assert.Equal(record.Signature, metadata.Files[Path.Combine("verification", "manifest.sig")]);
        Assert.Throws<InvalidDataException>(() => store.CloseExpiredEmptyVisit("volume", visit, "Fixture", issue.ExpiresAt));
    }

    [Fact]
    public void PersonalHistoryUsesEmployeeReferenceAndConnectedStatusHidesOtherVisitDetails()
    {
        var registry = new UsbRegistry(Database, DockSession.Engineering);
        Assert.True(registry.Enroll("first-volume", "First USB"));
        Assert.True(registry.Enroll("second-volume", "Second USB"));
        Assert.True(registry.Enroll("legacy-volume", "Legacy USB"));
        var alice = DockSession.FromRoles("same name", ["FieldEngineer"], "synthetic-employee-one");
        var bob = DockSession.FromRoles("same name", ["FieldEngineer"], "synthetic-employee-two");
        var aliceStore = new UsbVisitStore(Database, alice);
        var bobStore = new UsbVisitStore(Database, bob);
        using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var workstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Guid workstationId = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;

        void Reserve(string volume, DockSession session, UsbVisitStore store, bool bindEmployee)
        {
            var mediaId = registry.ActiveMediaId(volume);
            var issue = new UsbIssue(2, mediaId, Guid.NewGuid(), 1, now, now.AddHours(1),
                "fixture", new("definitions.enc", 1, Convert.ToHexString(SHA256.HashData([1]))),
                workstationId, SignedUsbRecords.KeyDigest(workstation),
                EmployeeReference: bindEmployee ? session.EmployeeReference : null);
            var signed = SignedUsbRecords.SignIssue(issue, issuer, now);
            store.Reserve(mediaId.ToString("N"), workstationId, signed.Payload, signed.Signature, issuer, workstation, now);
        }

        Reserve("first-volume", alice, aliceStore, true);
        Reserve("second-volume", bob, bobStore, true);
        Reserve("legacy-volume", alice, aliceStore, false);
        Assert.Equal("First USB", Assert.Single(aliceStore.PersonalVisits()).AssetLabel);
        Assert.Equal("Second USB", Assert.Single(bobStore.PersonalVisits()).AssetLabel);
        var connected = Assert.IsType<ConnectedUsbSummary>(aliceStore.ConnectedMedia("second-volume"));
        Assert.Equal("Second USB", connected.AssetLabel);
        Assert.True(connected.HasOpenVisit);
        Assert.Null(aliceStore.ConnectedMedia("unregistered"));
        Assert.Throws<UnauthorizedAccessException>(() => aliceStore.RecentVisits(connected.MediaId));
        Assert.Throws<UnauthorizedAccessException>(() => new UsbRegistry(Database, alice).List());


        var auditor = new UsbVisitStore(Database, DockSession.FromRoles("auditor", ["Auditor"]));
        Assert.Throws<UnauthorizedAccessException>(() => auditor.PersonalVisits());
        Assert.Throws<UnauthorizedAccessException>(() => auditor.ConnectedMedia("first-volume"));
        var admin = new UsbVisitStore(Database, DockSession.Engineering);
        Assert.Single(admin.RecentVisits(registry.ActiveMediaId("legacy-volume").ToString("N")));
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = Database, ForeignKeys = true }.ToString());
        connection.Open();
        return connection;
    }

    public void Dispose()
    {
        using (var connection = Open())
            SqliteConnection.ClearPool(connection);
        File.Delete(Database);
        _directory.Delete();
    }
}
