using System.Windows;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock.Views;

public partial class DockSignInHistoryWindow : Window
{
    internal DockSignInHistoryWindow(DockSession session)
    {
        InitializeComponent();
        Entries.ItemsSource = DockSignInHistory.ReadRecent(session);
    }
}
