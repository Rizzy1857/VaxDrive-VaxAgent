using System.Security;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class DockSessionTests
{
    [Fact]
    public void AdministratorRequiresSeparatePublisherGrant()
    {
        var administrator = DockSession.FromRoles("fixture", ["Administrator"]);
        Assert.True(administrator.Allows(DockPermission.ManageRegistration | DockPermission.MaintainMedia));
        Assert.False(administrator.Allows(DockPermission.Publish));
        Assert.True(DockSession.FromRoles("fixture", ["Administrator", "Publisher"]).Allows(DockPermission.Publish));
    }

    [Fact]
    public void AuditorAndFieldEngineerHaveDistinctPermissions()
    {
        var auditor = DockSession.FromRoles("fixture", ["Auditor"]);
        Assert.True(auditor.Allows(DockPermission.Review));
        Assert.False(auditor.Allows(DockPermission.Export));
        Assert.False(auditor.Allows(DockPermission.Triage));
        Assert.False(auditor.Allows(DockPermission.MaintainMedia));

        var field = DockSession.FromRoles("fixture", ["FieldEngineer"]);
        Assert.True(field.Allows(DockPermission.MaintainMedia));
        Assert.False(field.Allows(DockPermission.Review));
        Assert.False(field.Allows(DockPermission.ManageRegistration));
    }

    [Fact]
    public void PublisherGrantAloneCannotOpenDock()
    {
        Assert.Throws<SecurityException>(() => DockSession.FromRoles("fixture", []));
        Assert.Throws<SecurityException>(() => DockSession.FromRoles("fixture", ["Publisher"]));
    }
}
