using System.IO;
using VaxDrive.Shared.Usb;
using VaxDrive.Shared.Definitions;

namespace VaxDrive.VaxDock.Services;

internal sealed class WindowsUsbIssueTarget(DockMedia media) : IUsbIssueTarget
{
    public string VolumePath => media.VolumePath;

    public void ConfirmSelectionAndLayout()
    {
        if (!DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()) || !media.IsPresent())
            throw new IOException("Connect only the selected VAXDRIVE USB.");
        VerifyLayout(VolumePath);
    }

    internal static void VerifyLayout(string root)
    {
        CheckRootEntries(root);
        CheckEntries(Path.Combine(root, "identity"), false, ["registration.cert"]);
        CheckDefinitions(root);
        CheckEntries(Path.Combine(root, "verification"), false, [], ["manifest.json", "manifest.sig"]);
        CheckEntries(Path.Combine(root, "results"), false, []);
    }

    private static void CheckDefinitions(string root) =>
        CheckEntries(Path.Combine(root, "definitions"), false, ["definitions.enc"],
            ["inventory.json", "inventory.json.sig.json"]);

    public UsbDefinitionInventory VerifyDefinitions(DateTimeOffset now)
    {
        ConfirmSelectionAndLayout();
        byte[] Read(string name)
        {
            using var stream = UsbResultRetirement.OpenVerifiedPath(Path.Combine(VolumePath, "definitions", name), false)
                ?? throw new InvalidDataException($"Missing publisher file {name}.");
            if (stream.Length is <= 0 or > TrustedDefinitionPackLoader.MaximumSignatureBytes)
                throw new InvalidDataException("Invalid publisher file size.");
            byte[] contents = new byte[(int)stream.Length];
            stream.ReadExactly(contents);
            return contents;
        }
        using var database = OpenDefinitions();
        return UsbDefinitionInventory.Verify(new TrustedDefinitionPackLoader(), Read("inventory.json"),
            Read("inventory.json.sig.json"), database, now);
    }

    private static void CheckRootEntries(string path) =>
        CheckEntries(path, true, ["identity", "definitions", "verification", "results"],
            ["System Volume Information", ".Spotlight-V100", ".fseventsd"]);

    private static void CheckEntries(string path, bool directories, string[] required, string[]? optional = null)
    {
        var missing = new HashSet<string>(required, StringComparer.Ordinal);
        foreach (var item in new DirectoryInfo(path).EnumerateFileSystemInfos())
        {
            if (item.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                item.Attributes.HasFlag(FileAttributes.Directory) != directories ||
                (!missing.Remove(item.Name) && optional?.Contains(item.Name) != true))
                throw new InvalidDataException("Unexpected entry in the staged USB layout.");
        }
        if (missing.Count != 0)
            throw new InvalidDataException("The staged USB layout is incomplete.");
    }

    public byte[] ReadRegistration()
    {
        ConfirmSelectionAndLayout();
        using var file = UsbResultRetirement.OpenVerifiedPath(Path.Combine(VolumePath, "identity", "registration.cert"), false)
            ?? throw new IOException("Registration certificate is missing.");
        if (file.Length is <= 0 or > SignedUsbRecords.MaximumRegistrationBytes)
            throw new InvalidDataException("Invalid registration certificate size.");
        byte[] bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }

    public Stream OpenDefinitions()
    {
        ConfirmSelectionAndLayout();
        return UsbResultRetirement.OpenVerifiedPath(Path.Combine(VolumePath, "definitions", "definitions.enc"), false)
            ?? throw new IOException("Staged definitions are missing.");
    }

    private static string VerificationPath(string root, string name)
    {
        if (name is not ("manifest.json" or "manifest.sig"))
            throw new InvalidDataException("Unknown verification file.");
        return Path.Combine(root, "verification", name);
    }

    public byte[]? ReadVerificationFile(string name, int maximumLength)
    {
        ConfirmSelectionAndLayout();
        using var file = UsbResultRetirement.OpenVerifiedPath(VerificationPath(VolumePath, name), false);
        if (file is null)
            return null;
        if (file.Length > maximumLength)
            throw new InvalidDataException("The verification file exceeds its expected length.");
        byte[] bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }

    public void PublishNewVerificationFile(string name, ReadOnlySpan<byte> bytes)
    {
        ConfirmSelectionAndLayout();
        WriteNewFile(VolumePath, name, bytes);
        ConfirmSelectionAndLayout();
    }

    internal static void WriteNewFile(string root, string name, ReadOnlySpan<byte> bytes)
    {
        string destination = VerificationPath(root, name);
        WriteExclusive(destination, bytes);
    }

    internal void ProvisionRegistration(byte[] bytes)
    {
        if (!DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()) || !media.IsPresent())
            throw new IOException("The selected USB changed.");
        CheckRootEntries(VolumePath);
        CheckEntries(Path.Combine(VolumePath, "identity"), false, []);
        CheckDefinitions(VolumePath);
        CheckEntries(Path.Combine(VolumePath, "verification"), false, []);
        CheckEntries(Path.Combine(VolumePath, "results"), false, []);
        WriteExclusive(Path.Combine(VolumePath, "identity", "registration.cert"), bytes);
        if (!ReadRegistration().AsSpan().SequenceEqual(bytes))
            throw new IOException("USB registration read-back failed.");
    }

    private static void WriteExclusive(string destination, ReadOnlySpan<byte> bytes)
    {
        string directory = Path.GetDirectoryName(destination)!;
        using var directoryLock = UsbResultRetirement.LockVerificationDirectory(directory);
        if (File.Exists(destination))
            throw new IOException("The verification file already exists.");
        string temporary = Path.Combine(directory, $"{Guid.NewGuid():N}.tmp");
        using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            file.Write(bytes);
            file.Flush(flushToDisk: true);
        }
        File.Move(temporary, destination, overwrite: false);
    }
}
