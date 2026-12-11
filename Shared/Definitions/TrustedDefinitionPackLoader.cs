using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using VaxDrive.Models;

namespace VaxDrive.Shared.Definitions;

public sealed class DefinitionPackValidationException : Exception
{
    public DefinitionPackValidationException(string message) : base(message) { }
    public DefinitionPackValidationException(string message, Exception inner) : base(message, inner) { }
}

public sealed class DefinitionSignatureEnvelope
{
    [JsonPropertyName("signature_version")]
    public int SignatureVersion { get; set; }

    [JsonPropertyName("key_id")]
    public string KeyId { get; set; } = string.Empty;

    [JsonPropertyName("algorithm")]
    public string Algorithm { get; set; } = string.Empty;

    [JsonPropertyName("signature")]
    public string Signature { get; set; } = string.Empty;
}

public static class DefinitionTrustStore
{
    // Publisher public keys must be added through a reviewed application release.
    // An empty store intentionally makes all locally generated/downloaded packs untrusted.
    public static IReadOnlyDictionary<string, string> PublisherPublicKeys { get; } =
        new Dictionary<string, string>(StringComparer.Ordinal);
}

public sealed class TrustedDefinitionPackLoader
{
    internal const long MaximumPackBytes = 4 * 1024 * 1024;
    private const int MaximumRules = 20_000;
    private const int MaximumCards = 20_000;
    private const int MaximumIocs = 10_000;
    private readonly IReadOnlyDictionary<string, string> _publisherKeys;

    public TrustedDefinitionPackLoader(IReadOnlyDictionary<string, string>? publisherKeys = null)
    {
        _publisherKeys = publisherKeys ?? DefinitionTrustStore.PublisherPublicKeys;
    }

    public DefinitionPack Load(string packPath, long minimumSequence = 0, DateTimeOffset? now = null)
    {
        byte[] payload = ReadBounded(packPath, MaximumPackBytes);
        string signaturePath = packPath + ".sig.json";
        byte[] signatureBytes = ReadBounded(signaturePath, 16 * 1024);

        try
        {
            var options = new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
            var envelope = JsonSerializer.Deserialize<DefinitionSignatureEnvelope>(signatureBytes, options)
                ?? throw new DefinitionPackValidationException("Definition signature metadata is empty.");

            if (envelope.SignatureVersion != 1 || envelope.Algorithm != "ECDSA_P256_SHA256_P1363")
                throw new DefinitionPackValidationException("Unsupported definition signature format.");
            if (!_publisherKeys.TryGetValue(envelope.KeyId, out string? publicKeyPem))
                throw new DefinitionPackValidationException($"Definition publisher key '{envelope.KeyId}' is not trusted.");

            byte[] signature;
            try { signature = Convert.FromBase64String(envelope.Signature); }
            catch (FormatException ex) { throw new DefinitionPackValidationException("Definition signature is not valid base64.", ex); }
            if (signature.Length != 64) throw new DefinitionPackValidationException("Definition signature has an invalid length.");

            using var verifier = ECDsa.Create();
            verifier.ImportFromPem(publicKeyPem);
            if (!verifier.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                throw new DefinitionPackValidationException("Definition signature verification failed.");

            var pack = JsonSerializer.Deserialize<DefinitionPack>(payload)
                ?? throw new DefinitionPackValidationException("Definition pack is empty.");
            Validate(pack, envelope.KeyId, minimumSequence, now ?? DateTimeOffset.UtcNow);
            return pack;
        }
        catch (DefinitionPackValidationException) { throw; }
        catch (Exception ex) when (ex is JsonException or CryptographicException or IOException)
        {
            throw new DefinitionPackValidationException("Definition pack validation failed.", ex);
        }
    }

    internal static byte[] ReadBounded(string path, long maximumBytes)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new DefinitionPackValidationException($"Required definition file is missing: {info.Name}");
        if (info.Length <= 0 || info.Length > maximumBytes)
            throw new DefinitionPackValidationException($"Definition file '{info.Name}' has an invalid size.");

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, FileOptions.SequentialScan);
        byte[] bytes = new byte[(int)info.Length];
        int offset = 0;
        while (offset < bytes.Length)
        {
            int read = stream.Read(bytes, offset, bytes.Length - offset);
            if (read == 0) throw new DefinitionPackValidationException($"Definition file '{info.Name}' changed while being read.");
            offset += read;
        }
        if (stream.ReadByte() != -1) throw new DefinitionPackValidationException($"Definition file '{info.Name}' grew while being read.");
        return bytes;
    }

    private static void Validate(DefinitionPack pack, string verifiedKeyId, long minimumSequence, DateTimeOffset now)
    {
        if (pack.SchemaVersion != 1) throw new DefinitionPackValidationException("Unsupported definition schema version.");
        if (!string.Equals(pack.PublisherKeyId, verifiedKeyId, StringComparison.Ordinal))
            throw new DefinitionPackValidationException("Definition publisher key does not match its signature metadata.");
        if (pack.Sequence < minimumSequence) throw new DefinitionPackValidationException("Definition pack sequence is older than the accepted sequence.");
        if (pack.Sequence <= 0 || string.IsNullOrWhiteSpace(pack.PackVersion) || pack.PackVersion.Length > 128)
            throw new DefinitionPackValidationException("Definition identity is invalid.");
        if (!DateTimeOffset.TryParse(pack.Generated, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var generated) || generated > now.AddDays(1))
            throw new DefinitionPackValidationException("Definition generation timestamp is invalid.");
        if (!DateTimeOffset.TryParse(pack.ExpiresAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expires) || expires <= now || expires <= generated)
            throw new DefinitionPackValidationException("Definition pack is expired or has an invalid expiry.");
        if (pack.SoftwareCveRules == null || pack.RemediationCards == null || pack.ProcessIocs == null || pack.UsbAllowlist == null)
            throw new DefinitionPackValidationException("Definition collections cannot be null.");
        if (pack.SoftwareCveRules.Count > MaximumRules || pack.RemediationCards.Count > MaximumCards || pack.ProcessIocs.Count > MaximumIocs)
            throw new DefinitionPackValidationException("Definition pack exceeds supported item limits.");

        var cardIds = pack.RemediationCards.Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var rule in pack.SoftwareCveRules)
        {
            if (string.IsNullOrWhiteSpace(rule.Id) || rule.Id.Length > 128 || rule.Component.Length > 256)
                throw new DefinitionPackValidationException("Definition rule contains an invalid identifier or component.");
            if (!string.IsNullOrEmpty(rule.RemediationId) && !cardIds.Contains(rule.RemediationId))
                throw new DefinitionPackValidationException($"Definition rule '{rule.Id}' refers to a missing remediation.");
        }
    }
}
