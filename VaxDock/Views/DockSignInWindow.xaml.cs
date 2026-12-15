using System.Windows;

namespace VaxDrive.VaxDock.Views;

public partial class DockSignInWindow : Window
{
    internal DockSignInWindow(Services.DockSession session)
    {
        InitializeComponent();
        AccountName.Text = session.Name;
        AccountRoles.Text = $"Dock roles: {session.RoleSummary}";
    }

    private void Continue_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
    }
}
