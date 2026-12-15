using System.IO;
using System.Security.Cryptography;
using VaxDrive.Shared.Definitions;
using VaxDrive.Shared.Evidence;

namespace VaxDrive.VaxDock.Services;

internal static class DockDefinitions
{
    internal static string Cache(string root) =>
        App.Session.DevelopmentPublisher ? Path.Combine(root, "development") : root;

    internal static TrustedDefinitionPackLoader Loader()
    {
#if DEBUG
        if (App.Session.DevelopmentPublisher)
        {
            using var signer = OpenSigner();
            return new TrustedDefinitionPackLoader(new Dictionary<string, string>
            {
                [PublisherId] = signer.ExportSubjectPublicKeyInfoPem()
            });
        }
#endif
        return new TrustedDefinitionPackLoader();
    }

#if DEBUG
    internal const string PublisherId = "vaxdock-development-only";

    private static CngKey OpenKey(string name, CngAlgorithm algorithm)
    {
        if (CngKey.Exists(name))
            return CngKey.Open(name);

        var options = new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None };
        if (algorithm == CngAlgorithm.Rsa)
            options.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(3072), CngPropertyOptions.None));
        return CngKey.Create(algorithm, name, options);
    }

    internal static ECDsa OpenSigner()
    {
        using var key = OpenKey("VaxDock.Development.Publisher.v1", CngAlgorithm.ECDsaP256);
        return new ECDsaCng(key);
    }

    internal static Vax2RecipientKey OpenRecipient()
    {
        using var key = OpenKey("VaxDock.Development.Recipient.v1", CngAlgorithm.Rsa);
        var rsa = new RSACng(key);
        var digest = SHA256.HashData(rsa.ExportSubjectPublicKeyInfo());
        return new Vax2RecipientKey(new Guid(digest.AsSpan(0, 16)), rsa);
    }
#endif
}
