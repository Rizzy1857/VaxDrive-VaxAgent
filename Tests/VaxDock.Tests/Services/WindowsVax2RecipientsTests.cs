using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using VaxDrive.Shared.Evidence;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class WindowsVax2RecipientsTests
{
    [Fact]
    public void PinnedPublicAndPrivateCertificatesOpenTheSameEvidence()
    {
        using RSA key = RSA.Create(3072);
        var request = new CertificateRequest("CN=Vax2 Fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment, true));
        var now = DateTimeOffset.UtcNow;
        using var privateCertificate = request.CreateSelfSigned(now.AddHours(-1), now.AddHours(1));
        using var publicCertificate = X509CertificateLoader.LoadCertificate(privateCertificate.RawData);
        string pin = publicCertificate.GetCertHashString(HashAlgorithmName.SHA256);
        var id = Guid.NewGuid();

        using var sender = WindowsVax2Recipients.Resolve([publicCertificate], id, pin, false, now);
        byte[] payload = Vax2Envelope.Encrypt("fixture"u8, sender.RecipientId, sender.Key, 2, SHA256.HashData("build"u8));
        using var receiver = WindowsVax2Recipients.Resolve([privateCertificate], id, pin, true, now.AddDays(1));
        Assert.Equal("fixture"u8.ToArray(), Vax2Envelope.Decrypt(payload, receiver.RecipientId, receiver.Key).Plaintext);

        Assert.Throws<CryptographicException>(() => WindowsVax2Recipients.Resolve([publicCertificate], id, pin, true, now));
        Assert.Throws<CryptographicException>(() => WindowsVax2Recipients.Resolve([publicCertificate], id, pin, false, now.AddDays(1)));
        Assert.Throws<CryptographicException>(() => WindowsVax2Recipients.Resolve([publicCertificate, publicCertificate], id, pin, false, now));
        Assert.Throws<CryptographicException>(() => WindowsVax2Recipients.Resolve([publicCertificate], id, new string('0', 64), false, now));
    }
}
