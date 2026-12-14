using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using VaxDrive.Shared.Usb;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class UsbRegistrationAuthorityTests
{
    [Fact]
    public void RegistrationRequiresUniquePinnedSignerAndCannotOutliveIt()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Fixture", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var now = DateTimeOffset.UtcNow;
        using var signer = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(2));
        using var publicOnly = X509CertificateLoader.LoadCertificate(signer.RawData);
        string pin = signer.GetCertHashString(HashAlgorithmName.SHA256);
        var id = Guid.NewGuid();
        byte[] Sign(params X509Certificate2[] certificates) =>
            UsbRegistrationAuthority.Sign(certificates, pin, 30, id, "volume", now);

        Assert.Throws<CryptographicException>(() => Sign());
        Assert.Throws<CryptographicException>(() => Sign(signer, publicOnly));
        Assert.Throws<CryptographicException>(() => Sign(publicOnly));
        Assert.Throws<CryptographicException>(() =>
            UsbRegistrationAuthority.Sign([signer], pin, 30, id, "volume", now.AddDays(3)));
        var bytes = Sign(signer);
        SignedUsbRecords.VerifyRegistration(bytes, key, id, "volume", now, now.AddDays(1));
        Assert.Throws<InvalidDataException>(() =>
            SignedUsbRecords.VerifyRegistration(bytes, key, id, "volume", now, now.AddDays(3)));
    }
}
