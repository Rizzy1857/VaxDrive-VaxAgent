using System.Windows;
using VaxDrive.Shared.Usb;

namespace VaxDrive.VaxDock.Views;

public partial class UsbRemovalWindow : Window
{
    internal UsbRemovalWindow(UsbOperation operation, UsbRemovalResult result)
    {
        InitializeComponent();
        StepText.Text = operation == UsbOperation.Checkout ? "Visit issued" : "Visit closed";
        Heading.Text = result.Confirmed ? "Safe to remove the USB" : "Ejection unconfirmed";
        Instructions.Text = result.Message;
        Retry.Visibility = result.CanRetry ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Retry_Click(object sender, RoutedEventArgs e) => DialogResult = true;
}
