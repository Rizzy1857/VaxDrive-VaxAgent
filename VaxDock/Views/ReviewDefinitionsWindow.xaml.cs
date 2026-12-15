using System;
using System.IO;
using System.ComponentModel;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using VaxDrive.Models;
using VaxDrive.Shared.Definitions;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock.Views;

public partial class ReviewDefinitionsWindow : Window
{
    private readonly string cache;
    private ReviewRow[] rows = [];

    public ReviewDefinitionsWindow() : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "VaxDock", "definitions"), App.Session) { }

    internal ReviewDefinitionsWindow(string directory, DockSession session)
    {
        cache = directory;
        InitializeComponent();
        Account.Text = session.DevelopmentPublisher ? "Development signing" : session.Name;
        Rules.SelectionChanged += (_, _) => UpdateEditor();
        RefreshList();
        PublishButton.IsEnabled = false;
        try
        {
            string? path = Directory.Exists(cache) ? new DirectoryInfo(cache).EnumerateFiles("candidate_*.json")
                .OrderByDescending(file => file.LastWriteTimeUtc).ThenByDescending(file => file.Name, StringComparer.Ordinal)
                .FirstOrDefault()?.FullName : null;
            if (path is null)
            {
                StatusText.Text = "Run Sync NVD Definitions to download a candidate.";
                return;
            }

            var candidate = JsonSerializer.Deserialize<DefinitionPack>(
                TrustedDefinitionPackLoader.ReadBounded(path, TrustedDefinitionPackLoader.MaximumPackBytes),
                new JsonSerializerOptions { AllowDuplicateProperties = false });
            if (candidate?.SoftwareCveRules is not { Count: > 0 } rules)
                throw new DefinitionPackValidationException("The download has no rules to review.");

            rows = rules.Where(rule => rule?.Match?.Type == "unreviewed").Select(rule => new ReviewRow(rule)).ToArray();
            draftPath = Path.Combine(session.DevelopmentPublisher ? Path.Combine(cache, "development") : cache, "review-draft.json");
            RestoreDraft();
            saveTimer.Tick += (_, _) => SaveDraft();
            Closed += (_, _) => SaveDraft();
            ValidityDays.TextChanged += (_, _) => QueueSave();
            foreach (var row in rows)
                row.PropertyChanged += OnRuleChanged;
            RefreshList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or DefinitionPackValidationException)
        {
            StatusText.Text = $"Could not open the NVD download. {ex.Message}";
        }
    }

    private string? draftPath;
    private readonly System.Windows.Threading.DispatcherTimer saveTimer = new() { Interval = TimeSpan.FromMilliseconds(600) };
    private sealed record Edit(string Software, string Minimum, string Maximum, string Advisory, string Notes, bool Include);
    private sealed record Draft(string Days, Dictionary<string, Edit> Entries);
    private readonly Dictionary<string, Edit> edits = new();
    private bool dirty;

    private void RestoreDraft()
    {
        if (!File.Exists(draftPath)) return;
        try
        {
            var draft = JsonSerializer.Deserialize<Draft>(TrustedDefinitionPackLoader.ReadBounded(draftPath, 16 * 1024 * 1024));
            if (draft?.Entries == null) throw new JsonException();
            foreach (var row in rows)
            {
                if (!draft.Entries.TryGetValue(row.Key, out var edit) || edit == null) continue;
                row.Software = edit.Software;
                row.Minimum = edit.Minimum;
                row.Maximum = edit.Maximum;
                row.Advisory = edit.Advisory;
                row.Notes = edit.Notes;
                row.Include = edit.Include;
                edits[row.Key] = edit;
            }
            ValidityDays.Text = draft.Days;
            StatusText.Text = $"Restored {edits.Count} matching draft rows. Review selections before signing.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or DefinitionPackValidationException)
        {
            StatusText.Text = "Draft unavailable. Opened the downloaded rules.";
        }
    }

    private void QueueSave()
    {
        if (published) return;
        dirty = true;
        saveTimer.Stop();
        saveTimer.Start();
    }

    private void SaveDraft()
    {
        saveTimer.Stop();
        if (!dirty || published || draftPath == null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(draftPath)!);
            byte[] data = JsonSerializer.SerializeToUtf8Bytes(new Draft(ValidityDays.Text, edits));
            if (data.Length > 16 * 1024 * 1024) throw new IOException();
            File.WriteAllBytes(draftPath + ".pending", data);
            File.Move(draftPath + ".pending", draftPath, true);
            dirty = false;
            DraftStatus.Text = "Draft saved";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            DraftStatus.Text = "Draft save failed";
        }
    }

    private ReviewRow[] visible = [];
    private bool bulk;
    private bool published;

    private void UpdateEditor()
    {
        bool active = Rules.SelectedItem is ReviewRow;
        Editor.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
        Empty.Visibility = active ? Visibility.Collapsed : Visibility.Visible;
        Editor.ScrollToTop();
    }

    private void RefreshList()
    {
        var previous = Rules.SelectedItem as ReviewRow;
        string query = Search.Text.Trim();
        visible = rows.Where(row =>
            (MissingFilter.IsChecked != true || !row.Complete) &&
            (IncludedFilter.IsChecked != true || row.Include) &&
            (row.Context.Contains(query, StringComparison.OrdinalIgnoreCase) ||
             row.Candidate.Id?.Contains(query, StringComparison.OrdinalIgnoreCase) == true ||
             row.Software.Contains(query, StringComparison.OrdinalIgnoreCase) ||
             row.Options.Any(option => option.ToString().Contains(query, StringComparison.OrdinalIgnoreCase)))).ToArray();
        Rules.ItemsSource = visible;
        Rules.SelectedItem = previous is not null && visible.Contains(previous) ? previous : visible.FirstOrDefault();
        UpdateEditor();
        UpdateCounts();
    }

    private void UpdateCounts()
    {
        int selected = rows.Count(row => row.Include);
        int missing = rows.Count(row => row.Include && !row.Complete);
        int checkedVisible = visible.Count(row => row.Include);
        SelectAllRules.Content = $"Select all ({visible.Length})";
        SelectAllRules.IsEnabled = visible.Length > 0;
        SelectAllRules.IsChecked = checkedVisible == 0 ? false : checkedVisible == visible.Length ? true : null;
        Summary.Text = $"{selected} selected across all filters · {missing} incomplete";
        PublishButton.IsEnabled = !published && selected > 0 && missing == 0;
    }

    private void Search_Changed(object sender, TextChangedEventArgs e)
    {
        if (IsInitialized) RefreshList();
    }

    private void Filter_Click(object sender, RoutedEventArgs e) => RefreshList();

    private void Clear_Click(object sender, RoutedEventArgs e)
    {
        AllFilter.IsChecked = true;
        Search.Clear();
        RefreshList();
    }

    private void SelectAllRules_Click(object sender, RoutedEventArgs e) => SelectVisible(SelectAllRules.IsChecked == true);
    private void SelectComplete_Click(object sender, RoutedEventArgs e) => SelectVisible(null);

    private void SelectVisible(bool? include)
    {
        bulk = true;
        foreach (var row in visible)
            row.Include = include ?? row.Complete;
        bulk = false;
        QueueSave();
        RefreshList();
    }

    private void OnRuleChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (sender is ReviewRow row && e.PropertyName == nameof(ReviewRow.State))
        {
            edits[row.Key] = new Edit(row.Software, row.Minimum, row.Maximum, row.Advisory, row.Notes, row.Include);
            if (!bulk) QueueSave();
        }
        if (bulk) return;
        if (e.PropertyName == nameof(ReviewRow.Include) && IncludedFilter.IsChecked == true)
        {
            Dispatcher.InvokeAsync(RefreshList);
            return;
        }
        if (e.PropertyName != nameof(ReviewRow.State)) return;
        if (!published) StatusText.Text = "";
        UpdateCounts();
    }

    private void Next_Click(object sender, RoutedEventArgs e)
    {
        int start = Rules.SelectedIndex + 1;
        var next = visible.Skip(start).Concat(visible.Take(start)).FirstOrDefault(row => !row.Complete);
        if (next is null)
        {
            StatusText.Text = "All visible rules have complete details.";
            return;
        }
        StatusText.Text = "";
        Rules.SelectedItem = next;
        Rules.ScrollIntoView(next);
    }

    private void Publish_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(ValidityDays.Text, out int days) || days is < 1 or > 365)
        {
            StatusText.Text = "Enter a validity period from 1 to 365 days.";
            return;
        }

        try
        {
            var selected = rows.Where(row => row.Include).Select(row => row.ToRule()).ToList();
            if (selected.Count == 0)
            {
                StatusText.Text = "Select at least one reviewed rule.";
                return;
            }

            if (MessageBox.Show(this,
                    $"Sign and install {selected.Count} reviewed rule(s) for {days} day(s) as {App.Session.Name}?",
                    "Confirm definition publication", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK)
                return;
            var pack = DefinitionPackPublisher.Publish(cache, selected, days);
            published = true;
            saveTimer.Stop();
            DraftStatus.Text = "";
            try
            {
                if (draftPath != null) File.Delete(draftPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                DraftStatus.Text = "Old draft retained";
            }
            PublishButton.IsEnabled = false;
            StatusText.Text = $"Installed {pack.PackVersion} with {selected.Count} rule(s). Open View Definitions to inspect it.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or
                                   DefinitionPackValidationException or System.Security.SecurityException or OverflowException)
        {
            StatusText.Text = $"Could not publish definitions. {ex.Message}";
        }
    }

    private sealed class ReviewRow(SoftwareCveRule candidate) : INotifyPropertyChanged
    {
        public string Key { get; } = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(candidate)));
        public SoftwareCveRule Candidate { get; } = candidate;
        public event PropertyChangedEventHandler? PropertyChanged;
        private bool include;

        public bool Include
        {
            get => include;
            set
            {
                if (include == value) return;
                include = value;
                Notify(nameof(Include));
            }
        }
        private string software = candidate.Match.SoftwareName ?? "";
        private string minimum = candidate.Match.MinVersion ?? "";
        private string maximum = candidate.Match.MaxVersion ?? "";
        public string Software { get => software; set => UpdateField(ref software, value, nameof(Software)); }
        public string Minimum { get => minimum; set => UpdateField(ref minimum, value, nameof(Minimum)); }
        public string Maximum { get => maximum; set => UpdateField(ref maximum, value, nameof(Maximum)); }
        public bool HasChoices => Options.Length > 0;
        private void UpdateField(ref string current, string value, string name)
        {
            current = value ?? "";
            Notify(name);
        }

        private void Notify(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Label)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Guidance)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(State)));

        }

        private string advisoryUrl = string.IsNullOrWhiteSpace(candidate.AdvisoryUrl)
            ? NvdReviewSuggestions.RecordUrl(candidate.Id) : candidate.AdvisoryUrl;
        public string Advisory { get => advisoryUrl; set => UpdateField(ref advisoryUrl, value, nameof(Advisory)); }
        public string[] Sources { get; } = (candidate.CandidateSources ?? [])
            .Append(NvdReviewSuggestions.RecordUrl(candidate.Id)).Distinct().ToArray();
        public ProductOption[] Options { get; } = (candidate.CandidateOptions ?? [])
            .Where(option => option is not null).Select(option => new ProductOption(option)).ToArray();
        private ProductOption? selectedOption;
        public ProductOption? SelectedOption
        {
            get => selectedOption;
            set
            {
                if (value is null || value == selectedOption) return;
                selectedOption = value;
                Software = value.Match.SoftwareName ?? "";
                Minimum = value.Match.MinVersion ?? "";
                Maximum = value.Match.MaxVersion ?? "";
            }
        }

        public sealed record ProductOption(RuleMatch Match)
        {
            public override string ToString() =>
                $"{Match.SoftwareName}   {Match.MinVersion} … {Match.MaxVersion}";
        }

        private string notes = "";
        public string Notes { get => notes; set => UpdateField(ref notes, value, nameof(Notes)); }
        public string Context => $"{Candidate.Severity} · NVD search term {Candidate.Component}";
        public string Label => string.IsNullOrWhiteSpace(Software) ? Candidate.Component : Software;
        public bool Complete => Guidance.Length == 0;
        public string State => Complete ? "Filled" : "Needs details";
        public string Guidance
        {
            get
            {
                if (string.IsNullOrWhiteSpace(Software) || Software.Trim().Length > 256)
                    return HasChoices ? "Choose a product above or enter its name." : "Enter the name shown in your software inventory.";
                if (!DefinitionVersionRange.TryParse(Minimum.Trim(), Maximum.Trim(), out _, out _))
                    return "Check the affected versions. Enter at least one numeric limit.";
                if (Advisory.Length > 2048 || !Uri.TryCreate(Advisory.Trim(), UriKind.Absolute, out var source) ||
                    source.Scheme != Uri.UriSchemeHttps || string.IsNullOrWhiteSpace(source.Host))
                    return "Choose a source or enter an HTTPS link.";
                return Notes.Length > 2000 ? "Shorten the notes to 2,000 characters." : "";
            }
        }

        internal SoftwareCveRule ToRule()
        {
            string software = Software.Trim();
            string minimum = Minimum.Trim();
            string maximum = Maximum.Trim();
            if (software.Length is 0 or > 256 ||
                !DefinitionVersionRange.TryParse(minimum, maximum, out _, out _))
                throw new DefinitionPackValidationException($"{Candidate.Id} needs a software name and a valid version range. Use > for an exclusive minimum or < for an exclusive maximum.");
            if (Advisory.Length > 2048 || !Uri.TryCreate(Advisory.Trim(), UriKind.Absolute, out var advisory) ||
                advisory.Scheme != Uri.UriSchemeHttps || string.IsNullOrWhiteSpace(advisory.Host) || Notes.Length > 2000)
                throw new DefinitionPackValidationException($"{Candidate.Id} needs an HTTPS source URL and at most 2,000 characters of notes.");

            return new SoftwareCveRule
            {
                Id = Candidate.Id,
                Component = software,
                Severity = Candidate.Severity,
                Status = "VendorAdvisory",
                AdvisoryUrl = advisory.AbsoluteUri,
                ReviewNotes = Notes.Trim(),
                Match = new RuleMatch
                {
                    Type = "installed_software",
                    SoftwareName = software,
                    MinVersion = minimum,
                    MaxVersion = maximum
                }
            };
        }
    }
}
