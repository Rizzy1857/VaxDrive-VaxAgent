using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Data.Sqlite;
using Xunit;
using VaxDrive.Models;
using VaxDrive.Shared.Evidence;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock.Tests.Services;

[Collection("Database")]
public sealed class IngestPipelineTests : IDisposable
{
    private readonly string _dbPath;
    private readonly string _driveRoot;
    private readonly byte[] _aesKey = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _hmacKey = RandomNumberGenerator.GetBytes(32);

    public IngestPipelineTests()
    {
        _dbPath = Path.Combine(Path.GetTempPath(), "vax-ingest-" + Guid.NewGuid() + ".db");
        _driveRoot = Path.Combine(Path.GetTempPath(), "vax-drive-" + Guid.NewGuid());
        Directory.CreateDirectory(Path.Combine(_driveRoot, "results", "2026-09-29"));
        DatabaseBootstrap.Initialize(_dbPath);
    }

    [Fact]
    public async Task RunAsync_ValidLegacyEnvelope_PersistsLowTrustProvenance()
    {
        WriteEnvelope("first.vax", CreateResult("11111111-2222-3333-4444-555555555555", "Windows fixture"));
        var pipeline = new IngestPipeline(new ScanRepository(), new QuarantineService());

        IngestSummary summary = await pipeline.RunAsync(_driveRoot, _hmacKey, _aesKey);

        Assert.Equal(1, summary.Detected);
        Assert.Equal(1, summary.Imported);
        Assert.Equal(0, summary.Rejected);

        using SqliteCommand command = DatabaseBootstrap.GetConnection().CreateCommand();
        command.CommandText = "SELECT EvidenceSchemaVersion, EnvelopeTrust, SourceContentHash, SourceFilename FROM Scans;";
        using SqliteDataReader reader = command.ExecuteReader();
        Assert.True(reader.Read());
        Assert.Equal(1, reader.GetInt32(0));
        Assert.Equal("legacy-self-keyed-vax1", reader.GetString(1));
        Assert.Equal(64, reader.GetString(2).Length);
        Assert.Equal("first.vax", reader.GetString(3));
    }

    [Fact]
    public async Task RunAsync_DuplicateScanIdWithDifferentContent_RejectsSecondPayload()
    {
        const string scanId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        WriteEnvelope("first.vax", CreateResult(scanId, "Windows fixture A"));
        WriteEnvelope("second.vax", CreateResult(scanId, "Windows fixture B"));
        var pipeline = new IngestPipeline(new ScanRepository(), new QuarantineService());

        IngestSummary summary = await pipeline.RunAsync(_driveRoot, _hmacKey, _aesKey);

        Assert.Equal(2, summary.Detected);
        Assert.Equal(1, summary.Imported);
        Assert.Equal(1, summary.Rejected);

        using SqliteCommand command = DatabaseBootstrap.GetConnection().CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM Scans WHERE ScanId = @scanId;";
        command.Parameters.AddWithValue("@scanId", scanId);
        Assert.Equal(1L, Convert.ToInt64(command.ExecuteScalar()));
    }

    [Theory]
    [InlineData(1, 1, 0)]
    [InlineData(2, 0, 1)]
    public async Task RunAsync_Vax2UsesRecipientKeyAndChecksAuthenticatedSchema(
        int envelopeSchema, int imported, int rejected)
    {
        using RSA recipient = RSA.Create(3072);
        var id = Guid.NewGuid();
        var result = CreateResult("11111111-2222-3333-4444-555555555555", "Windows fixture");
        byte[] envelope = Vax2Envelope.Encrypt(JsonSerializer.SerializeToUtf8Bytes(result),
            id, recipient, envelopeSchema, SHA256.HashData("build"u8));
        File.WriteAllBytes(Path.Combine(_driveRoot, "results", "2026-09-29", "recipient.vax"), envelope);
        var pipeline = new IngestPipeline(new ScanRepository(), new QuarantineService(), requestedId =>
        {
            Assert.Equal(id, requestedId);
            return new Vax2RecipientKey(id, RSA.Create(recipient.ExportParameters(true)));
        });

        var summary = await pipeline.RunAsync(_driveRoot, null, null);
        Assert.Equal(imported, summary.Imported);
        Assert.Equal(rejected, summary.Rejected);

        using var command = DatabaseBootstrap.GetConnection().CreateCommand();
        command.CommandText = "SELECT EnvelopeTrust FROM Scans";
        if (imported == 1)
            Assert.Equal("vax2-recipient-only", command.ExecuteScalar());
        else
            Assert.Null(command.ExecuteScalar());
    }

    private ScanResult CreateResult(string scanId, string os)
    {
        return new ScanResult
        {
            EvidenceSchemaVersion = 1,
            CollectorVersion = "1.0.0",
            ScanId = scanId,
            DeviceFingerprint = "0011223344556677",
            Timestamp = DateTime.UtcNow,
            Os = os,
            ScanCompleteness = "100%",
            CheckErrors = new Dictionary<string, string>()
        };
    }

    private void WriteEnvelope(string filename, ScanResult result)
    {
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(result);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        using (var aes = new AesGcm(_aesKey, AesGcm.TagByteSizes.MaxSize))
        {
            aes.Encrypt(nonce, plaintext, ciphertext, tag);
        }

        byte[] hmacInput = new byte[nonce.Length + ciphertext.Length + tag.Length];
        Buffer.BlockCopy(nonce, 0, hmacInput, 0, nonce.Length);
        Buffer.BlockCopy(ciphertext, 0, hmacInput, nonce.Length, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, hmacInput, nonce.Length + ciphertext.Length, tag.Length);
        byte[] hmac = HMACSHA256.HashData(_hmacKey, hmacInput);

        using var envelope = new MemoryStream();
        envelope.Write("VAX1"u8);
        envelope.Write(nonce);
        envelope.Write(tag);
        envelope.Write(new[]
        {
            (byte)(ciphertext.Length >> 24),
            (byte)(ciphertext.Length >> 16),
            (byte)(ciphertext.Length >> 8),
            (byte)ciphertext.Length
        });
        envelope.Write(ciphertext);
        envelope.Write(hmac);

        File.WriteAllBytes(Path.Combine(_driveRoot, "results", "2026-09-29", filename), envelope.ToArray());
        CryptographicOperations.ZeroMemory(plaintext);
    }

    public void Dispose()
    {
        SqliteConnection connection = DatabaseBootstrap.GetConnection();
        connection.Close();
        connection.Dispose();
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_driveRoot)) Directory.Delete(_driveRoot, recursive: true);
        if (File.Exists(_dbPath)) File.Delete(_dbPath);
    }
}
