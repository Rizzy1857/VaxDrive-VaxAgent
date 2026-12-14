using System.Security.Cryptography;
using VaxDrive.Shared.Evidence;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class Vax2EnvelopeTests
{
    [Fact]
    public void PublicKeyRoundTripPreservesEvidenceAndAuthenticatedMetadata()
    {
        using RSA recipient = RSA.Create(3072);
        using RSA publicKey = RSA.Create();
        publicKey.ImportParameters(recipient.ExportParameters(false));
        var id = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");
        byte[] plaintext = "synthetic evidence"u8.ToArray();
        byte[] build = SHA256.HashData("build"u8);
        byte[] encrypted = Vax2Envelope.Encrypt(plaintext, id, publicKey, 2, build);

        Assert.Equal("56415832010100112233445566778899AABBCCDDEEFF00000002",
            Convert.ToHexString(encrypted.AsSpan(0, 26)));
        Assert.NotEqual(encrypted, Vax2Envelope.Encrypt(plaintext, id, publicKey, 2, build));
        var evidence = Vax2Envelope.Decrypt(encrypted, id, recipient);
        Assert.Equal(plaintext, evidence.Plaintext);
        Assert.Equal(build, evidence.CollectorBuildDigest);
        Assert.Equal(2, evidence.SchemaVersion);
    }

    [Fact]
    public void RejectsTamperedEnvelopeAndWrongRecipient()
    {
        using RSA recipient = RSA.Create(3072);
        using RSA wrongKey = RSA.Create(3072);
        var id = Guid.NewGuid();
        byte[] encrypted = Vax2Envelope.Encrypt("synthetic evidence"u8, id, recipient, 2,
            SHA256.HashData("build"u8));

        Assert.ThrowsAny<CryptographicException>(() => Vax2Envelope.Decrypt(encrypted, id, wrongKey));
        Assert.ThrowsAny<CryptographicException>(() => Vax2Envelope.Decrypt(encrypted, Guid.NewGuid(), recipient));
        Assert.ThrowsAny<CryptographicException>(() => Vax2Envelope.Decrypt(encrypted.AsSpan(0, encrypted.Length - 1), id, recipient));

        foreach (int offset in new[] { 4, 26, 58, 64, 76, encrypted.Length - 17, encrypted.Length - 1 })
        {
            byte[] tampered = (byte[])encrypted.Clone();
            tampered[offset] ^= 1;
            Assert.ThrowsAny<CryptographicException>(() => Vax2Envelope.Decrypt(tampered, id, recipient));
        }
    }
}
