using System.Security;
using System.Security.Principal;
using Microsoft.Win32;
using VaxDrive.Shared.Usb;

namespace VaxDrive.VaxDock.Services;

[Flags]
internal enum DockPermission
{
    Review = 1,
    Triage = 2,
    Export = 4,
    Intelligence = 8,
    MaintainMedia = 16,
    ManageRegistration = 32,
    Publish = 64,
    ViewSignInHistory = 128
}

internal sealed class DockSession
{
    private const DockPermission All = DockPermission.Review | DockPermission.Triage | DockPermission.Export |
        DockPermission.Intelligence | DockPermission.MaintainMedia | DockPermission.ManageRegistration | DockPermission.Publish |
        DockPermission.ViewSignInHistory;

    internal static DockSession Engineering { get; } = new("Engineering session", All, false);
    private readonly DockPermission _permissions;

    private DockSession(string name, DockPermission permissions, bool managed, string roleSummary = "Engineering")
    {
        Name = name;
        EmployeeReference = SignedUsbRecords.EmployeeReference(name);
        _permissions = permissions;
        Managed = managed;
        RoleSummary = roleSummary;
    }

    internal string Name { get; }
    internal string EmployeeReference { get; private init; }
    internal bool Managed { get; }
    internal string RoleSummary { get; }
    internal bool DevelopmentPublisher { get; private init; }
    internal bool CanSignDefinitions => DevelopmentPublisher || (Managed && Allows(DockPermission.Publish));
    internal bool Allows(DockPermission permission) => (_permissions & permission) == permission;

    internal void ConfirmMediaAccess()
    {
        if (!Allows(DockPermission.MaintainMedia))
            throw new SecurityException("This Dock role cannot process USB returns.");

        if (Managed)
            VerifyManagedMediaAccess(Open());
    }

    internal void ConfirmRegistrationAccess()
    {
        if (!Allows(DockPermission.ManageRegistration))
            throw new SecurityException("This Dock role cannot change USB registrations.");

        if (Managed)
            VerifyManagedMediaAccess(Open(), DockPermission.ManageRegistration);
    }

    internal void VerifyManagedMediaAccess(DockSession current, DockPermission required = DockPermission.MaintainMedia)
    {
        if (!current.Managed || !string.Equals(Name, current.Name, StringComparison.OrdinalIgnoreCase) ||
            !current.Allows(required) || EmployeeReference != current.EmployeeReference)
            throw new SecurityException("Your Windows account or USB permissions changed. Reopen Dock to continue.");
    }

    internal static DockSession Open()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var policy = machine.OpenSubKey(@"SOFTWARE\Policies\VaxDrive\DockAccess");
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (!identity.IsAuthenticated || identity.IsAnonymous || identity.IsGuest || identity.IsSystem ||
            identity.User is null)
            throw new SecurityException("Dock requires an authenticated employee Windows session.");

        if (policy is null)
        {
#if DEBUG
            var grant = typeof(DockSession).Assembly
                .GetCustomAttributes(typeof(System.Reflection.AssemblyMetadataAttribute), false)
                .Cast<System.Reflection.AssemblyMetadataAttribute>()
                .SingleOrDefault(attribute => attribute.Key == "DockDevelopmentAdmin");
            if (grant?.Value is string file && System.IO.File.Exists(file) &&
                (System.IO.File.GetAttributes(file) & System.IO.FileAttributes.ReparsePoint) == 0 &&
                new System.IO.FileInfo(file).Length <= 256 &&
                System.IO.File.ReadAllText(file).Trim() == identity.User.Value)
                return new DockSession(identity.Name, All & ~DockPermission.Publish, true,
                    "Administrator, Publisher (development only)") { DevelopmentPublisher = true, EmployeeReference = SignedUsbRecords.EmployeeReference(identity.User.Value) };
#endif
            throw new SecurityException("Dock access is not configured. Ask IT to assign a Windows group under DockAccess.");
        }

        var principal = new WindowsPrincipal(identity);
        var roles = new List<string>();
        foreach (string name in new[] { "Administrator", "Analyst", "FieldEngineer", "Auditor", "Publisher" })
        {
            object? setting = policy.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (setting is null)
                continue;
            if (setting is not string sidText)
                throw new SecurityException($"Dock role {name} requires a Windows group SID.");

            SecurityIdentifier sid;
            try { sid = new SecurityIdentifier(sidText); }
            catch (ArgumentException ex) { throw new SecurityException($"Dock role {name} has an invalid SID.", ex); }
            if (principal.IsInRole(sid))
                roles.Add(name);
        }

        return FromRoles(identity.Name, roles, identity.User.Value);
    }

    internal static DockSession FromRoles(string name, IEnumerable<string> roles, string? sid = null)
    {
        DockPermission permissions = 0;
        bool publisher = false;
        var assignedRoles = roles.Distinct(StringComparer.Ordinal).ToArray();
        foreach (string role in assignedRoles)
        {
            switch (role)
            {
                case "Administrator":
                    permissions |= All & ~DockPermission.Publish;
                    break;
                case "Analyst":
                    permissions |= DockPermission.Review | DockPermission.Triage | DockPermission.Export | DockPermission.Intelligence;
                    break;
                case "FieldEngineer":
                    permissions |= DockPermission.MaintainMedia;
                    break;
                case "Auditor":
                    permissions |= DockPermission.Review | DockPermission.ViewSignInHistory;
                    break;
                case "Publisher":
                    publisher = true;
                    break;
            }
        }

        if (permissions == 0)
            throw new SecurityException("This Windows account has no assigned Dock role.");

        if (publisher)
            permissions |= DockPermission.Publish;

        return new DockSession(name, permissions, true, string.Join(", ", assignedRoles))
        { EmployeeReference = SignedUsbRecords.EmployeeReference(sid ?? name) };
    }
}
