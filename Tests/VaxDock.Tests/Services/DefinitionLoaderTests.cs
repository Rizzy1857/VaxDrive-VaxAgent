using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using VaxDrive.Models;
using VaxDrive.Shared.Definitions;
using VaxDrive.Shared.Evidence;
using System.Buffers.Binary;
using Xunit;

namespace VaxDrive.VaxDock.Tests.Services;

public sealed class DefinitionLoaderTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "vax-definitions-" + Guid.NewGuid());
    private readonly ECDsa _publisher = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public DefinitionLoaderTests() => Directory.CreateDirectory(_directory);

    [Fact]
    public void SchemaTwoExplicitVersionSchemeRejectsLegacyOrUnknownSemantics()
    {
        var pack = ValidPack();
        pack.SoftwareCveRules[0].Match = new RuleMatch
        {
            Type = "installed_software", SoftwareName = "Engineering Suite", MinVersion = "1.0", MaxVersion = "<2.0",
            VersionScheme = SoftwareRuleMatcher.NumericVPrefix
        };
        Assert.Throws<DefinitionPackValidationException>(() => CreateLoader().Load(WriteSignedPack(pack)));
        pack.SchemaVersion = 2;
        Assert.Equal(SoftwareRuleMatcher.NumericVPrefix, CreateLoader().Load(WriteSignedPack(pack)).SoftwareCveRules[0].Match.VersionScheme);
        pack.SoftwareCveRules[0].Match.VersionScheme = "unknown";
        Assert.Throws<DefinitionPackValidationException>(() => CreateLoader().Load(WriteSignedPack(pack)));
        pack.SoftwareCveRules[0].Match.VersionScheme = SoftwareRuleMatcher.NumericVPrefix;
        pack.SchemaVersion = 3;
        Assert.Throws<DefinitionPackValidationException>(() => CreateLoader().Load(WriteSignedPack(pack)));
    }

    [Fact]
    public void EncryptedRulesRequireInnerSignatureAndMatchingInventory()
    {
        var now = DateTimeOffset.UtcNow;
        var pack = ValidPack();
        string path = WriteSignedPack(pack);
        byte[] signature = File.ReadAllBytes(path + ".sig.json");
        byte[] payload = File.ReadAllBytes(path);
        byte[] bundle = new byte[4 + signature.Length + payload.Length];
        BinaryPrimitives.WriteInt32BigEndian(bundle, signature.Length);
        signature.CopyTo(bundle, 4);
        payload.CopyTo(bundle, 4 + signature.Length);
        using var recipient = new Vax2RecipientKey(Guid.NewGuid(), RSA.Create(3072));
        byte[] Encrypt() => Vax2Envelope.Encrypt(bundle, recipient.RecipientId, recipient.Key, 1,
            SHA256.HashData("VaxDrive.Definitions.v1"u8));
        byte[] encrypted = Encrypt();
        var inventory = new UsbDefinitionInventory(1, pack.PublisherKeyId, pack.PackVersion, pack.Sequence,
            now, now.AddHours(1), new("definitions.enc", encrypted.Length, Convert.ToHexString(SHA256.HashData(encrypted))));
        DefinitionPack Read(UsbDefinitionInventory expected) =>
            EncryptedDefinitionPack.Decrypt(CreateLoader(), expected, encrypted, recipient, now);
        Assert.Single(Read(inventory).SoftwareCveRules);
        Assert.Throws<InvalidDataException>(() => Read(inventory with { PackVersion = "other" }));
        encrypted[^1] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() => Read(inventory));
        bundle[^1] ^= 1;
        encrypted = Encrypt();
        Assert.Throws<DefinitionPackValidationException>(() => Read(inventory));
    }

    [Fact]
    public void SignedInventoryBindsEncryptedBytesVersionAndValidity()
    {
        byte[] encrypted = [1, 2, 3];
        var now = DateTimeOffset.UtcNow;
        var inventory = new UsbDefinitionInventory(1, "test-publisher", "fixture", 42, now,
            now.AddHours(1), new("definitions.enc", encrypted.Length, Convert.ToHexString(SHA256.HashData(encrypted))));
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(inventory);
        byte[] signature = JsonSerializer.SerializeToUtf8Bytes(new DefinitionSignatureEnvelope
        {
            SignatureVersion = 1,
            KeyId = "test-publisher",
            Algorithm = "ECDSA_P256_SHA256_P1363",
            Signature = Convert.ToBase64String(_publisher.SignData(payload, HashAlgorithmName.SHA256))
        });
        using var stream = new MemoryStream(encrypted);
        UsbDefinitionInventory Check(DateTimeOffset time, long floor = 1) =>
            UsbDefinitionInventory.Verify(CreateLoader(), payload, signature, stream, time, floor);
        Assert.Equal(inventory, Check(now));
        Assert.Throws<InvalidDataException>(() => Check(now, 43));
        Assert.Throws<InvalidDataException>(() => Check(now.AddHours(1)));
        encrypted[0] ^= 1;
        Assert.Throws<InvalidDataException>(() => Check(now));
        payload[0] ^= 1;
        Assert.Throws<DefinitionPackValidationException>(() => Check(now));
    }

    [Fact]
    public void Load_ValidSignedPack_ReturnsPack()
    {
        string path = WriteSignedPack(ValidPack());
        Assert.Single(CreateLoader().Load(path).SoftwareCveRules);
    }

    [Fact]
    public void Load_TamperedPack_IsRejected()
    {
        string path = WriteSignedPack(ValidPack());
        File.AppendAllText(path, " ");
        Assert.Throws<DefinitionPackValidationException>(() => CreateLoader().Load(path));
    }

    [Fact]
    public void Load_UnsignedPack_IsRejected()
    {
        string path = WriteSignedPack(ValidPack());
        File.Delete(path + ".sig.json");
        Assert.Throws<DefinitionPackValidationException>(() => CreateLoader().Load(path));
    }

    [Fact]
    public void Load_ExpiredPack_IsRejected()
    {
        var pack = ValidPack();
        pack.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O");
        Assert.Throws<DefinitionPackValidationException>(() => CreateLoader().Load(WriteSignedPack(pack)));
    }

    [Fact]
    public void Load_OlderSequence_IsRejected()
    {
        string path = WriteSignedPack(ValidPack());
        Assert.Throws<DefinitionPackValidationException>(() => CreateLoader().Load(path, minimumSequence: 43));
    }

    [Fact]
    public void Install_PublishesVerifiedPairAndLeavesCacheUnchangedOnTampering()
    {
        string source = WriteSignedPack(ValidPack());
        string cache = Path.Combine(_directory, "installed");
        var loader = CreateLoader();
        var installed = VaxDrive.VaxDock.Services.DefinitionPackInstaller.Install(source, cache, loader);

        string[] files = Directory.GetFiles(cache);
        string packPath = Assert.Single(Directory.GetFiles(cache, "definitions_*.json"),
            path => !path.EndsWith(".sig.json", StringComparison.Ordinal));
        Assert.Equal(installed.Sequence, loader.Load(packPath).Sequence);
        Assert.Equal(File.ReadAllBytes(source), File.ReadAllBytes(packPath));
        Assert.Equal(File.ReadAllBytes(source + ".sig.json"), File.ReadAllBytes(packPath + ".sig.json"));

        File.AppendAllText(source, " ");
        Assert.Throws<DefinitionPackValidationException>(() =>
            VaxDrive.VaxDock.Services.DefinitionPackInstaller.Install(source, cache, loader));
        Assert.Equal(files.Length, Directory.GetFiles(cache).Length);
    }
    [Fact]
    public void Publish_RequiresTrustedSigningKeyAndInstallsReadablePack()
    {
        string cache = Path.Combine(_directory, "published");
        var loader = CreateLoader();
        var pack = ValidPack();
        using var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Assert.Throws<DefinitionPackValidationException>(() =>
            VaxDrive.VaxDock.Services.DefinitionPackPublisher.SignAndInstall(pack, wrongKey, cache, loader));
        Assert.False(Directory.Exists(cache));

        VaxDrive.VaxDock.Services.DefinitionPackPublisher.SignAndInstall(pack, _publisher, cache, loader);
        string path = Assert.Single(Directory.GetFiles(cache, "definitions_*.json"),
            name => !name.EndsWith(".sig.json", StringComparison.Ordinal));
        Assert.Equal(pack.PackVersion, loader.Load(path).PackVersion);
    }
    [Fact]
    public void Install_CheckpointRejectsRollbackAndConflictingContentAcrossCalls()
    {
        string cache = Path.Combine(_directory, "checkpoint");
        var pack = ValidPack();
        string original = WriteSignedPack(pack);
        VaxDrive.VaxDock.Services.DefinitionPackInstaller.Install(original, cache, CreateLoader());
        VaxDrive.VaxDock.Services.DefinitionPackInstaller.Install(original, cache, CreateLoader());

        pack.PackVersion += "-different";
        string conflict = WriteSignedPack(pack);
        Assert.Throws<DefinitionPackValidationException>(() =>
            VaxDrive.VaxDock.Services.DefinitionPackInstaller.Install(conflict, cache, CreateLoader()));

        pack.Sequence--;
        string older = WriteSignedPack(pack);
        Assert.Throws<DefinitionPackValidationException>(() =>
            VaxDrive.VaxDock.Services.DefinitionPackInstaller.Install(older, cache, CreateLoader()));
        Assert.Single(Directory.GetFiles(cache, "definitions_*.json"),
            path => !path.EndsWith(".sig.json", StringComparison.Ordinal));
    }
    [Fact]
    public void Export_ProducesPackageReadableByAgent()
    {
        var pack = ValidPack();
        pack.PublishedBy = "fixture-publisher";
        pack.SoftwareCveRules[0].AdvisoryUrl = "https://example.test/advisory";
        string source = WriteSignedPack(pack);
        var loader = CreateLoader();
        var now = DateTimeOffset.UtcNow;
        using var recipient = new Vax2RecipientKey(Guid.NewGuid(), RSA.Create(3072));
        var bundle = VaxDrive.VaxDock.Services.EncryptedDefinitionExport.Create(File.ReadAllBytes(source),
            File.ReadAllBytes(source + ".sig.json"), recipient, _publisher, loader, now);
        using var stream = new MemoryStream(bundle.Encrypted);
        var inventory = UsbDefinitionInventory.Verify(loader, bundle.Inventory, bundle.Signature, stream, now);
        var restored = EncryptedDefinitionPack.Decrypt(loader, inventory, bundle.Encrypted, recipient, now);
        Assert.Equal(pack.Sequence, restored.Sequence);
        Assert.Equal(pack.PublishedBy, restored.PublishedBy);
        Assert.Equal(pack.SoftwareCveRules[0].AdvisoryUrl, restored.SoftwareCveRules[0].AdvisoryUrl);
    }
    private TrustedDefinitionPackLoader CreateLoader() => new(new Dictionary<string, string>
    {
        ["test-publisher"] = _publisher.ExportSubjectPublicKeyInfoPem()
    });

    private string WriteSignedPack(DefinitionPack pack)
    {
        string path = Path.Combine(_directory, Guid.NewGuid() + ".json");
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(pack);
        File.WriteAllBytes(path, payload);
        byte[] signature = _publisher.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        File.WriteAllText(path + ".sig.json", JsonSerializer.Serialize(new DefinitionSignatureEnvelope
        {
            SignatureVersion = 1,
            KeyId = "test-publisher",
            Algorithm = "ECDSA_P256_SHA256_P1363",
            Signature = Convert.ToBase64String(signature)
        }));
        return path;
    }

    private static DefinitionPack ValidPack() => new()
    {
        SchemaVersion = 1,
        Sequence = 42,
        PublisherKeyId = "test-publisher",
        PackVersion = "2026.09.29",
        Generated = DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O"),
        ExpiresAt = DateTimeOffset.UtcNow.AddDays(30).ToString("O"),
        SoftwareCveRules = new List<SoftwareCveRule> { new() { Id = "CVE-2026-0001", Component = "Test", RemediationId = "REM-001" } },
        RemediationCards = new List<RemediationCard> { new() { Id = "REM-001", Title = "Test Risk" } }
    };

    public void Dispose()
    {
        _publisher.Dispose();
        Directory.Delete(_directory, recursive: true);
    }
}
