using System.Windows;

namespace VaxDrive.VaxDock.Views;

public partial class DockSignInWindow : Window
{
    internal DockSignInWindow(string accountName)
    {
        InitializeComponent();
        AccountName.Text = accountName;
    }

    private void Continue_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
    }
}
