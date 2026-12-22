using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using VaxDrive.Models;
using VaxDrive.Shared.Definitions;

namespace VaxDrive.VaxDock.Views;

public partial class SyncedDefinitions : Window
{
    public SyncedDefinitions()
    {
        InitializeComponent();
        Loaded += SyncedDefinitions_Loaded;
    }

    private void SyncedDefinitions_Loaded(object sender, RoutedEventArgs e) => LoadDefinitions();

    private void DebugPreview_Click(object sender, RoutedEventArgs e) => LoadDefinitions();

    private void LoadDefinitions()
    {
        bool preview = DebugPreview.IsChecked == true;
        string cacheDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VaxDock", "definitions");
        if (!preview && App.Session.DevelopmentPublisher)
            cacheDir = Services.DockDefinitions.Cache(cacheDir);
        string searchPattern = preview ? "candidate_*.json" : "definitions_*.json";

        PackVersionText.Text = string.Empty;
        GeneratedText.Text = string.Empty;
        RulesCountText.Text = string.Empty;
        RulesList.ItemsSource = null;
        StatusText.Text = preview ? "Untrusted candidate preview. For inspection only." : string.Empty;

        try
        {
            var latest = Directory.Exists(cacheDir)
                ? new DirectoryInfo(cacheDir).EnumerateFiles(searchPattern)
                    .Where(file => !file.Name.EndsWith(".sig.json", StringComparison.OrdinalIgnoreCase))
                    .OrderByDescending(file => file.LastWriteTimeUtc)
                    .ThenByDescending(file => file.Name, StringComparer.Ordinal)
                    .FirstOrDefault()
                : null;

            if (latest is null)
            {
                StatusText.Text = preview
                    ? "No NVD candidates found. Run an NVD sync to download one."
                    : "No trusted definitions found. Enable debug preview to inspect a downloaded candidate.";
                return;
            }

            var pack = preview
                ? JsonSerializer.Deserialize<DefinitionPack>(TrustedDefinitionPackLoader.ReadBounded(
                    latest.FullName, Services.NvdSyncService.MaximumCandidateBytes))
                : Services.DockDefinitions.Loader().Load(latest.FullName);

            if (pack?.SoftwareCveRules is null || (preview && pack.SoftwareCveRules.Count == 0))
                throw new JsonException("The selected file contains no candidate rules.");

            PackVersionText.Text = pack.PackVersion;
            GeneratedText.Text = pack.Generated;
            RulesCountText.Text = pack.SoftwareCveRules.Count.ToString();
            RulesList.ItemsSource = pack.SoftwareCveRules;
            if (!preview)
                StatusText.Text = $"Sequence {pack.Sequence} · Publisher key {pack.PublisherKeyId} · Published by {pack.PublishedBy ?? "Unrecorded"}";
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or IOException or UnauthorizedAccessException or JsonException or DefinitionPackValidationException)
        {
            StatusText.Text = preview
                ? $"Could not preview the candidate. {ex.Message}"
                : $"Could not load trusted definitions. {ex.Message}";
        }
    }

    private void RulesList_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        var sv = sender as ScrollViewer;
        if (sv == null) return;

        // Calculate opacity for Top Gradient (fades in as you scroll down)
        TopGradient.Opacity = Math.Min(sv.VerticalOffset / 50.0, 1.0);

        // Calculate opacity for Bottom Gradient (fades out as you reach the bottom)
        double bottomDistance = sv.ScrollableHeight - sv.VerticalOffset;
        BottomGradient.Opacity = sv.ScrollableHeight <= 0 ? 0 : Math.Min(bottomDistance / 50.0, 1.0);
    }
}
