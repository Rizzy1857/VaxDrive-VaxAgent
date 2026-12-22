using System.Security.Cryptography;
using System.Text.Json;
using System.IO;
using VaxDrive.Models;
using VaxDrive.Shared.Definitions;
using VaxDrive.Shared.Evidence;
using System;
using Xunit;
using VaxDrive.VaxAgent;
using VaxDrive.VaxAgent.Checks;

namespace VaxDrive.VaxAgent.Tests.Checks;

public class CveMatchCheckTests
{
    [Fact]
    public void Run_MissingDefinitions_ReportsUnavailableAssessment()
    {
        var check = new CveMatchCheck(null);

        CheckResult result = check.Run(new ScanContext(), System.Threading.CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("unavailable", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(2, true)]
    public void SignedEncryptedReviewedRulesPreserveCollectorBoundaryResults(int schema, bool vPrefix)
    {
        var now = DateTimeOffset.UtcNow;
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var recipient = new Vax2RecipientKey(Guid.NewGuid(), RSA.Create(3072));
        var loader = new TrustedDefinitionPackLoader(new Dictionary<string, string>
        {
            ["fixture"] = signer.ExportSubjectPublicKeyInfoPem()
        });
        var pack = new DefinitionPack
        {
            SchemaVersion = schema, Sequence = 42, PackVersion = "fixture", PublisherKeyId = "fixture",
            Generated = now.AddMinutes(-1).ToString("O"), ExpiresAt = now.AddDays(1).ToString("O"),
            SoftwareCveRules =
            [
                new() { Id = "CVE-2025-1001", Component = "Engineering Suite",
                    Match = new() { Type = "installed_software", SoftwareName = "Engineering Suite", MinVersion = "1.0", MaxVersion = "<2.0" } },
                new() { Id = "CVE-2025-1002", Component = "Engineering Suite",
                    Match = new() { Type = "installed_software", SoftwareName = "Engineering Suite", MinVersion = "2.0", MaxVersion = "2.0" } }
            ]
        };
        if (vPrefix) foreach (var rule in pack.SoftwareCveRules) rule.Match.VersionScheme = SoftwareRuleMatcher.NumericVPrefix;
        byte[] Sign(byte[] data) => JsonSerializer.SerializeToUtf8Bytes(new DefinitionSignatureEnvelope
        {
            SignatureVersion = 1, KeyId = "fixture", Algorithm = "ECDSA_P256_SHA256_P1363",
            Signature = Convert.ToBase64String(signer.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        });
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(pack);
        byte[] encrypted = EncryptedDefinitionPack.Encrypt(payload, Sign(payload), recipient);
        var inventory = new UsbDefinitionInventory(1, "fixture", pack.PackVersion, pack.Sequence,
            now.AddMinutes(-1), now.AddDays(1),
            new("definitions.enc", encrypted.Length, Convert.ToHexString(SHA256.HashData(encrypted))));
        byte[] inventoryBytes = JsonSerializer.SerializeToUtf8Bytes(inventory);
        using var stream = new MemoryStream(encrypted);
        var verified = UsbDefinitionInventory.Verify(loader, inventoryBytes, Sign(inventoryBytes), stream, now);
        var decrypted = EncryptedDefinitionPack.Decrypt(loader, verified, encrypted, recipient, now);

        var software = new SoftwareEntry { DisplayName = "Engineering Suite", DisplayVersion = vPrefix ? "V2.0.0" : "2.0.0" };
        string[] expected = pack.SoftwareCveRules.Where(rule =>
            SoftwareRuleMatcher.Evaluate(rule.Match, software) == SoftwareRuleMatch.Match).Select(rule => rule.Id).ToArray();
        var context = new ScanContext();
        context.InstalledSoftware.Add(software);
        Assert.True(new CveMatchCheck(decrypted).Run(context, CancellationToken.None).Success);
        Assert.Equal(expected, context.Result.Findings.Select(finding => finding.Id).ToArray());
        Assert.Equal("CVE-2025-1002", Assert.Single(expected));
    }

    [Theory]
    [InlineData("2.0.0", "1.0", "<2.0", false)]
    [InlineData("2.0.0", "1.0", "2.0", true)]
    [InlineData("2.0.0", "2.0", "2.0", true)]
    [InlineData("1.9.9", "", "<2.0", true)]
    [InlineData("4.0.0", "4.0", "", true)]
    [InlineData("vendor-build", "1.0", "2.0", false)]
    public void ActualCollectorMatchesTheSharedPreviewBounds(string version, string lower, string upper, bool affected)
    {
        var entry = new VaxDrive.Models.SoftwareEntry { DisplayName = "Engineering Suite", DisplayVersion = version };
        var rule = new VaxDrive.Models.SoftwareCveRule
        {
            Id = "CVE-2025-1001",
            Match = new VaxDrive.Models.RuleMatch { Type = "installed_software", SoftwareName = entry.DisplayName, MinVersion = lower, MaxVersion = upper }
        };
        var check = new CveMatchCheck(new VaxDrive.Models.DefinitionPack { SoftwareCveRules = [rule] });
        var context = new ScanContext();
        context.InstalledSoftware.Add(entry);
        Assert.True(check.Run(context, System.Threading.CancellationToken.None).Success);
        Assert.Equal(affected, context.Result.Findings.Count == 1);
        Assert.Equal(affected, VaxDrive.Models.SoftwareRuleMatcher.Evaluate(rule.Match, entry) == VaxDrive.Models.SoftwareRuleMatch.Match);
    }

    [Theory]
    [InlineData("1.2.3", "1.0.0", "2.0.0", true)]
    [InlineData("0.9.0", "1.0.0", "2.0.0", false)]
    [InlineData("2.1.0", "1.0.0", "2.0.0", false)]
    [InlineData("1.2.3", null, "2.0.0", true)]
    [InlineData("bad", "1.0.0", "2.0.0", false)]
    [InlineData("1.5.0-beta", "1.0.0", "2.0.0", true)] // Tests pre-release suffix ignore
    public void TryParseSemVer_BoundsCheck_WorksCorrectly(string version, string? minBound, string? maxBound, bool expectedMatch)
    {
        if (!CveMatchCheck.TryParseSemVer(version, out Version parsedVersion))
        {
            // If it can't parse, it doesn't match and shouldn't throw
            Assert.False(expectedMatch);
            return;
        }

        bool match = true;

        if (!string.IsNullOrEmpty(minBound))
        {
            if (CveMatchCheck.TryParseSemVer(minBound, out Version minVersion))
            {
                if (parsedVersion < minVersion) match = false;
            }
        }

        if (!string.IsNullOrEmpty(maxBound))
        {
            if (CveMatchCheck.TryParseSemVer(maxBound, out Version maxVersion))
            {
                if (parsedVersion > maxVersion) match = false;
            }
        }

        Assert.Equal(expectedMatch, match);
    }
}
