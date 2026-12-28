using System.Runtime.InteropServices;
using System.Windows;

namespace VaxDrive.VaxDock.Views;

public partial class UsbVisitCodeWindow : Window
{
    internal UsbVisitCodeWindow(string code, DateTimeOffset expiresAt)
    {
        InitializeComponent();
        CodeText.Text = $"{code[..4]}-{code[4..8]}-{code[8..12]}-{code[12..]}";
        ExpiryText.Text = $"Expires {expiresAt:u}";
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Clipboard.SetText(CodeText.Text);
            CopyStatus.Text = "Copied.";
        }
        catch (ExternalException)
        {
            CopyStatus.Text = "Clipboard unavailable. Record the displayed code privately.";
        }
    }

    private void Confirm_Click(object sender, RoutedEventArgs e) => DialogResult = true;
}
