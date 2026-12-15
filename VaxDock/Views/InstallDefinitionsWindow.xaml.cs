using System;
using System.IO;
using System.Windows;
using Microsoft.Win32;
using VaxDrive.Shared.Definitions;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock.Views;

public partial class InstallDefinitionsWindow : Window
{
    public InstallDefinitionsWindow()
    {
        InitializeComponent();
        SigningAccessText.Text = App.Session.CanSignDefinitions
            ? App.Session.DevelopmentPublisher
                ? "Development only. Signing and export use test keys for your Windows account."
                : $"Signing as {App.Session.Name}"
            : "Sign in to Dock with a managed Windows account that has the Publisher role to use these actions.";
    }

    private void ReviewPack_Click(object sender, RoutedEventArgs e)
    {
        if (!App.Session.CanSignDefinitions)
        {
            StatusText.Text = "To sign, reopen Dock with a Windows account assigned the Publisher role. Contact your Dock administrator for access.";
            return;
        }

        new ReviewDefinitionsWindow { Owner = this }.ShowDialog();
    }

    private void ExportPack_Click(object sender, RoutedEventArgs e)
    {
        if (!App.Session.CanSignDefinitions)
        {
            StatusText.Text = "To export, reopen Dock with a Windows account assigned the Publisher role. Contact your Dock administrator for access.";
            return;
        }

        string cache = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VaxDock", "definitions");
        var picker = new OpenFileDialog
        {
            Title = "Select the signed definitions pack to encrypt",
            Filter = "Definitions JSON (definitions_*.json)|definitions_*.json",
            InitialDirectory = DockDefinitions.Cache(cache),
            CheckFileExists = true
        };
        if (picker.ShowDialog(this) != true)
            return;

        try
        {
            string folder = EncryptedDefinitionExport.Export(picker.FileName, cache);
            StatusText.Text = $"Encrypted definitions saved to {folder}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DefinitionPackValidationException or
                                   System.Security.Cryptography.CryptographicException or System.Security.SecurityException)
        {
            StatusText.Text = $"Could not export the pack. {ex.Message}";
        }
    }

    private void OpenPack_Click(object sender, RoutedEventArgs e)
    {
        if (!App.Session.CanSignDefinitions)
        {
            StatusText.Text = "Installing definitions requires the Publisher role.";
            return;
        }

        var picker = new OpenFileDialog
        {
            Title = "Open signed definitions pack",
            Filter = "Definitions JSON (definitions_*.json)|definitions_*.json|JSON files (*.json)|*.json",
            CheckFileExists = true
        };
        if (picker.ShowDialog(this) != true)
            return;

        try
        {
            string cache = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VaxDock", "definitions");
            var pack = DefinitionPackInstaller.Install(picker.FileName, DockDefinitions.Cache(cache), DockDefinitions.Loader());
            StatusText.Text = $"Installed definitions {pack.PackVersion} (sequence {pack.Sequence}). Open View Definitions to inspect the pack.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DefinitionPackValidationException or System.Security.Cryptography.CryptographicException)
        {
            StatusText.Text = $"Could not install the pack. {ex.Message}";
        }
    }
}
