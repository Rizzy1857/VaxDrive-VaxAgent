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
    private readonly DockSession reviewSession;
    private ReviewRow[] rows = [];

    public ReviewDefinitionsWindow() : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "VaxDock", "definitions"), App.Session)
    {
        if (!App.Session.Allows(DockPermission.Review)) return;
        try
        {
            inventoryNames = Data.ScanRepository.ReadVerifiedSoftwareNames();
            inventoryKeys = inventoryNames.Select(NormalizeProduct).Where(key => key.Length > 0).ToHashSet();
            UpdateInventoryFilter();
            UpdateAliasEditor();
        }
        catch (Microsoft.Data.Sqlite.SqliteException)
        {
            StatusText.Text = "Verified inventory names are unavailable. You can still enter aliases manually.";
        }
    }

    internal ReviewDefinitionsWindow(string directory, DockSession session, string[]? verifiedNames = null)
    {
        cache = directory;
        reviewSession = session;
        inventoryNames = verifiedNames ?? [];
        inventoryKeys = inventoryNames.Select(NormalizeProduct).Where(key => key.Length > 0).ToHashSet();
        InitializeComponent();
        Account.Text = session.DevelopmentPublisher ? "Development signing" : session.Name;
        Rules.SelectionChanged += (_, _) => UpdateEditor();
        aliasesPath = Path.Combine(session.DevelopmentPublisher ? Path.Combine(cache, "development") : cache, "product-aliases.json");
        LoadAliases();
        UpdateInventoryFilter();
        ProductFilter.SelectionChanged += (_, _) =>
        {
            UpdateAliasEditor();
            RefreshList();
        };
        LoadProductFilter();
        UpdateAliasEditor();
        RefreshList();
        PublishButton.IsEnabled = false;
        draftPath = Path.Combine(session.DevelopmentPublisher ? Path.Combine(cache, "development") : cache, "review-draft.json");
        saveTimer.Tick += (_, _) => SaveDraft();
        Closed += (_, _) => { previewCancellation.Cancel(); SaveDraft(); };
        LoadCandidates();
        ValidityDays.TextChanged += (_, _) => QueueSave();
    }

    private void LoadCandidates()
    {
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
                TrustedDefinitionPackLoader.ReadBounded(path, NvdSyncService.MaximumCandidateBytes),
                new JsonSerializerOptions { AllowDuplicateProperties = false });
            if (candidate?.SoftwareCveRules is not { Count: > 0 } rules)
                throw new DefinitionPackValidationException("The download has no rules to review.");

            rows = rules.Where(rule => rule?.Match?.Type == "unreviewed").Select(LoadCnaEvidence).SelectMany(ExpandRanges).Select(rule => new ReviewRow(rule)).ToArray();
            RestoreDraft();
            saveTimer.Stop();
            dirty = false;
            foreach (var row in rows)
                row.PropertyChanged += OnRuleChanged;
            LoadProductFilter();
            RefreshList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or DefinitionPackValidationException)
        {
            StatusText.Text = $"Could not open the NVD download. {ex.Message}";
        }
    }

    private SoftwareCveRule LoadCnaEvidence(SoftwareCveRule rule)
    {
        try
        {
            string path = CnaAdvisoryReview.SavedPath(cache, rule.Id);
            if (File.Exists(path))
                CnaAdvisoryReview.Enrich(rule, CnaAdvisoryReview.Analyze(
                    TrustedDefinitionPackLoader.ReadBounded(path, CnaAdvisoryReview.MaximumRecordBytes), rule.Id));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or
                                   DefinitionPackValidationException or InvalidOperationException)
        {
            rule.CandidateCnaDigest = "UNAVAILABLE";
            rule.CandidateDiagnostics = (rule.CandidateDiagnostics ?? [])
                .Append("Saved CNA evidence could not be read. Reimport the matching record before approving this rule.").ToArray();
        }
        return rule;
    }

    private void ImportCna_Click(object sender, RoutedEventArgs e)
    {
        if (published || !reviewSession.Allows(DockPermission.Review) || Rules.SelectedItem is not ReviewRow row) return;
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = $"Open CVE JSON 5 record for {row.Candidate.Id}",
            Filter = "CVE JSON record (*.json)|*.json",
            CheckFileExists = true,
            Multiselect = false
        };
        if (dialog.ShowDialog(this) != true) return;
        SaveDraft();
        if (dirty) return;
        string id = row.Candidate.Id;
        try
        {
            var analysis = CnaAdvisoryReview.Import(dialog.FileName, cache, id);
            RefreshCna(id, analysis);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or
                                   DefinitionPackValidationException or InvalidOperationException)
        {
            StatusText.Text = $"Could not import CVE record. {ex.Message}";
        }
    }

    private async void FetchCna_Click(object sender, RoutedEventArgs e)
    {
        if (published || !reviewSession.Allows(DockPermission.Review) || Rules.SelectedItem is not ReviewRow row) return;
        SaveDraft();
        if (dirty) return;
        string id = row.Candidate.Id;
        FetchCnaButton.IsEnabled = false;
        ImportCnaButton.IsEnabled = false;
        PublishButton.IsEnabled = false;
        StatusText.Text = $"Fetching {id} from the official CVE List...";
        try
        {
            var analysis = await CnaAdvisoryReview.FetchAsync(cache, id, previewCancellation.Token);
            if (!previewCancellation.IsCancellationRequested) RefreshCna(id, analysis);
        }
        catch (OperationCanceledException)
        {
            if (!previewCancellation.IsCancellationRequested) StatusText.Text = "CVE List request timed out. Existing evidence retained.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException or
                                   DefinitionPackValidationException or InvalidOperationException or System.Net.Http.HttpRequestException)
        {
            StatusText.Text = $"Could not fetch CVE record. {ex.Message}";
        }
        finally
        {
            FetchCnaButton.IsEnabled = true;
            ImportCnaButton.IsEnabled = true;
            UpdateCounts();
        }
    }

    private void RefreshCna(string id, CnaAdvisoryReview.Analysis analysis)
    {
        SaveDraft();
        edits.Clear();
        LoadCandidates();
        Rules.SelectedItem = visible.FirstOrDefault(candidate => candidate.Candidate.Id == id);
        QueueSave();
        SaveDraft();
        StatusText.Text = $"Loaded {id} with {analysis.Options.Length} supported CNA range(s). Review both evidence sources and explicitly approve the applicable ranges.";
    }

    private static IEnumerable<SoftwareCveRule> ExpandRanges(SoftwareCveRule rule)
    {
        if (rule.CandidateOptions is not { Length: > 1 })
        {
            yield return rule;
            yield break;
        }

        foreach (var option in rule.CandidateOptions)
        {
            yield return new SoftwareCveRule
            {
                Id = rule.Id, Severity = rule.Severity, Component = rule.Component, Status = rule.Status,
                RemediationId = rule.RemediationId, AdvisoryUrl = rule.AdvisoryUrl,
                CandidateSources = rule.CandidateSources, CandidateDiagnostics = rule.CandidateDiagnostics,
                CandidateParserVersion = rule.CandidateParserVersion, CandidateCnaDigest = rule.CandidateCnaDigest, Match = option
            };
        }
    }

    private void Rebuild_Click(object sender, RoutedEventArgs e)
    {
        SaveDraft();
        if (dirty) return;

        try
        {
            int count = NvdSyncService.RebuildSuggestions(cache);
            if (count == 0)
            {
                StatusText.Text = "No saved NVD records. Run Sync NVD Definitions first.";
                return;
            }

            edits.Clear();
            LoadCandidates();
            StatusText.Text = $"Rebuilt suggestions for {count} CVEs from saved NVD data. Unchanged drafts were restored.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or
                                   JsonException or DefinitionPackValidationException)
        {
            StatusText.Text = $"Could not rebuild suggestions. {ex.Message}";
        }
    }

    private string? draftPath;
    private readonly System.Windows.Threading.DispatcherTimer saveTimer = new() { Interval = TimeSpan.FromMilliseconds(600) };
    private sealed record Edit(string Software, string Minimum, string Maximum, string Advisory, string Notes, bool Include, string? VersionFormat = null);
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
            foreach (var entry in draft.Entries)
                if (entry.Value is not null) edits[entry.Key] = entry.Value with { Include = false };
            foreach (var row in rows)
            {
                if (!draft.Entries.TryGetValue(row.Key, out var edit) || edit == null) continue;
                row.Software = edit.Software;
                row.Minimum = edit.Minimum;
                row.Maximum = edit.Maximum;
                row.Advisory = edit.Advisory;
                row.Notes = edit.Notes;
                if (edit.VersionFormat is not null) row.VersionFormat = edit.VersionFormat;
                row.Include = edit.Include;
                edits[row.Key] = edit;
            }
            ValidityDays.Text = draft.Days;
            StatusText.Text = $"Restored {rows.Count(row => edits.ContainsKey(row.Key))} matching draft rows. Review selections before signing.";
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

    private string[] inventoryNames = [];
    private HashSet<string> inventoryKeys = [];

    private bool IsInInventory(string product) =>
        inventoryKeys.Contains(NormalizeProduct(aliases.TryGetValue(product, out var alias) ? alias : product));

    private void UpdateInventoryFilter()
    {
        InventoryOnly.IsEnabled = inventoryKeys.Count > 0;
        InventoryStatus.Text = inventoryKeys.Count == 0
            ? "No verified software inventory available yet."
            : "";
    }
    private readonly string aliasesPath;
    private readonly Dictionary<string, string> aliases = new(StringComparer.OrdinalIgnoreCase);

    private void LoadAliases()
    {
        if (!File.Exists(aliasesPath)) return;
        try
        {
            var data = TrustedDefinitionPackLoader.ReadBounded(aliasesPath, 1024 * 1024);
            foreach (var entry in JsonSerializer.Deserialize<Dictionary<string, string>>(data) ?? [])
                if (!string.IsNullOrWhiteSpace(entry.Value) && entry.Value.Length <= 256)
                    aliases[entry.Key] = entry.Value;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or DefinitionPackValidationException)
        {
            StatusText.Text = "Could not read saved product aliases.";
        }
    }

    private void UpdateAliasEditor()
    {
        var choice = ProductFilter.SelectedItem as ProductChoice;
        AliasName.IsEnabled = choice?.Name is not null;
        AliasName.Text = choice?.Name is string name && aliases.TryGetValue(name, out var alias) ? alias : "";
        if (choice?.Name is string product && AliasName.Text.Length == 0)
        {
            string normalized = NormalizeProduct(product);
            var matches = inventoryNames.Where(name => name.Length <= AliasName.MaxLength &&
                    normalized.Length > 0 && NormalizeProduct(name) == normalized)
                .Distinct(StringComparer.OrdinalIgnoreCase).Take(2).ToArray();
            if (matches.Length == 1)
            {
                AliasName.Text = matches[0];
                AliasStatus.Text = $"Suggested from verified inventory. Confirm the product before saving. {choice.Count} CVEs list it.";
                return;
            }
        }

        AliasStatus.Text = choice?.Name is null
            ? "Choose a product to save its installed name."
            : $"{choice.Count} CVEs list this product. Saving an alias leaves their rules for individual review.";
    }

    private static string NormalizeProduct(string value) =>
        string.Concat(value.Where(character => !char.IsWhiteSpace(character) && character != '_' && character != '/')).ToUpperInvariant();

    private void SaveAlias_Click(object sender, RoutedEventArgs e)
    {
        if (ProductFilter.SelectedItem is not ProductChoice { Name: string product }) return;
        string alias = AliasName.Text.Trim();
        string[] affected = rows.Where(row => row.ProductNames.Contains(product, StringComparer.OrdinalIgnoreCase))
            .Select(row => row.Candidate.Id).Distinct().OrderBy(id => id, StringComparer.Ordinal).ToArray();
        string preview = string.Join(", ", affected.Take(20));
        if (affected.Length > 20) preview += $" and {affected.Length - 20} more";
        if (MessageBox.Show(this, $"Save this mapping for {affected.Length} CVEs? Their existing selections will be cleared.\n\n{preview}",
                "Confirm product mapping", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        var updated = new Dictionary<string, string>(aliases, StringComparer.OrdinalIgnoreCase);
        if (alias.Length == 0) updated.Remove(product);
        else updated[product] = alias;

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(aliasesPath)!);
            string pending = aliasesPath + "." + Guid.NewGuid().ToString("N") + ".pending";
            File.WriteAllBytes(pending, JsonSerializer.SerializeToUtf8Bytes(updated));
            File.Move(pending, aliasesPath, overwrite: true);
            if (!aliases.TryGetValue(product, out var priorAlias) || priorAlias != alias)
                foreach (var row in rows.Where(row => row.ProductNames.Contains(product, StringComparer.OrdinalIgnoreCase)))
                    row.Include = false;
            aliases.Clear();
            foreach (var entry in updated) aliases.Add(entry.Key, entry.Value);
            RefreshList();
            StatusText.Text = alias.Length == 0 ? "Alias removed." : "Alias saved. Use it on a CVE after confirming its product.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            StatusText.Text = $"Could not save the alias. {ex.Message}";
        }
    }

    private void UseAlias_Click(object sender, RoutedEventArgs e)
    {
        if (Rules.SelectedItem is not ReviewRow row) return;
        string product = NvdReviewSuggestions.ProductKey(row.SelectedOption?.Match ?? row.Candidate.Match);
        if (string.IsNullOrWhiteSpace(product) || !aliases.TryGetValue(product, out var alias))
        {
            StatusText.Text = "Choose the affected product and save an alias for it first.";
            return;
        }

        row.Software = alias;
        row.Include = false;
        StatusText.Text = "Installed name filled. Confirm the version range and include the rule when ready.";
    }

    private sealed record ProductChoice(string? Name, int Count)
    {
        public override string ToString() => Name is null ? "All products" : $"{Name} ({Count})";
    }

    private void LoadProductFilter()
    {
        string? prior = (ProductFilter.SelectedItem as ProductChoice)?.Name;
        var choices = rows.SelectMany(row => row.ProductNames.Select(name => (name, row.Candidate.Id)))
            .GroupBy(item => item.name, StringComparer.OrdinalIgnoreCase)
            .OrderBy(group => group.Key, StringComparer.OrdinalIgnoreCase)
            .Select(group => new ProductChoice(group.Key, group.Select(item => item.Id).Distinct().Count()))
            .Prepend(new ProductChoice(null, rows.Length)).ToArray();
        ProductFilter.ItemsSource = choices;
        ProductFilter.SelectedItem = choices.FirstOrDefault(choice =>
            string.Equals(prior, choice.Name, StringComparison.OrdinalIgnoreCase)) ?? choices[0];
    }

    private void RefreshList()
    {
        var previous = Rules.SelectedItem as ReviewRow;
        string query = Search.Text.Trim();
        string? product = (ProductFilter.SelectedItem as ProductChoice)?.Name;
        visible = rows.Where(row =>
            (product is null || row.ProductNames.Contains(product, StringComparer.OrdinalIgnoreCase)) &&
            (InventoryOnly.IsChecked != true || (product is not null
                ? IsInInventory(product)
                : row.ProductNames.Any(IsInInventory))) &&
            (MissingFilter.IsChecked != true || !row.Complete) &&
            (IncludedFilter.IsChecked != true || row.Include) &&
            (row.Context.Contains(query, StringComparison.OrdinalIgnoreCase) ||
             row.Candidate.Id?.Contains(query, StringComparison.OrdinalIgnoreCase) == true ||
             row.Software.Contains(query, StringComparison.OrdinalIgnoreCase) ||
             row.ProductNames.Any(name => aliases.TryGetValue(name, out var alias) && alias.Contains(query, StringComparison.OrdinalIgnoreCase)) ||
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
        int eligible = visible.Count(row => row.Complete && !row.RequiresIndividualReview);
        SelectAllRules.Content = $"Select all eligible ({eligible})";
        SelectAllRules.IsEnabled = visible.Length > 0;
        SelectAllRules.IsChecked = checkedVisible == 0 ? false : checkedVisible == visible.Length ? true : null;
        Summary.Text = $"{selected} selected across all filters · {missing} incomplete";
        PublishButton.IsEnabled = !published && FetchCnaButton?.IsEnabled != false && selected > 0 && missing == 0;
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
        InventoryOnly.IsChecked = false;
        ProductFilter.SelectedIndex = 0;
        RefreshList();
    }

    private void SelectAllRules_Click(object sender, RoutedEventArgs e) => SelectVisible(SelectAllRules.IsChecked == true);
    private void SelectComplete_Click(object sender, RoutedEventArgs e) => SelectVisible(null);

    private void SelectVisible(bool? include)
    {
        bulk = true;
        foreach (var row in visible)
            if (include == false) row.Include = false;
            else if (!row.RequiresIndividualReview && row.Complete) row.Include = true;
        bulk = false;
        QueueSave();
        RefreshList();
    }

    private void OnRuleChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (sender is ReviewRow row && e.PropertyName == nameof(ReviewRow.State))
        {
            edits[row.Key] = new Edit(row.Software, row.Minimum, row.Maximum, row.Advisory, row.Notes, row.Include, row.VersionFormat);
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

    private readonly CancellationTokenSource previewCancellation = new();

    private async void Preview_Click(object sender, RoutedEventArgs e)
    {
        if (!reviewSession.Allows(DockPermission.Review) || published) return;
        PreviewButton.IsEnabled = false;
        try
        {
            var proposed = rows.Where(row => row.Include).Select(row => row.ToRule()).ToArray();
            if (proposed.Length == 0)
            {
                StatusText.Text = "Select at least one complete rule to preview.";
                return;
            }

            string directory = DockDefinitions.Cache(cache);
            DefinitionPack? baseline = DefinitionPackInstaller.HighestAcceptedSequence(directory) == 0 ? null :
                DefinitionPackInstaller.LoadAccepted(directory, DockDefinitions.Loader());
            var previous = baseline?.SoftwareCveRules.ToArray() ?? [];
            string database = Data.DatabaseBootstrap.GetConnection().DataSource;
            StatusText.Text = "Comparing retained, verified software inventory...";
            var result = await Task.Run(() => DefinitionAssessmentPreview.Run(database, previous, proposed,
                VaxDrive.Shared.Evidence.WindowsVax2Recipients.OpenDecryptionKey, previewCancellation.Token));
            if (previewCancellation.IsCancellationRequested) return;

            string baselineLabel = baseline is null ? "No previously accepted pack. Counts show proposed findings only." :
                $"Previous pack: {baseline.PackVersion}.";
            string changes = string.Join("\n", result.AddedByCve.OrderByDescending(item => item.Value)
                .Take(20).Select(item => $"+ {item.Key}: {item.Value} device(s)")
                .Concat(result.RemovedByCve.OrderByDescending(item => item.Value).Take(20)
                    .Select(item => $"- {item.Key}: {item.Value} device(s)")));
            string message = $"{baselineLabel}\nVerified devices examined: {result.Examined} of {result.Available}. " +
                $"{result.Unavailable} recent records unavailable; up to 50 recent devices sampled.\n" +
                $"Added: {result.Added}; removed: {result.Removed}; unchanged: {result.Unchanged}.\n" +
                $"Unsupported matching version entries: previous {result.UnsupportedBefore}, proposed {result.UnsupportedAfter}.\n" +
                $"Non-software rules excluded: {result.OtherRules}. Results reflect retained inventory dates.\n\n{changes}";
            MessageBox.Show(this, message, "Proposed software assessment", MessageBoxButton.OK, MessageBoxImage.Information);
            StatusText.Text = $"Previewed {result.Examined} verified device(s). No evidence or installed pack changed.";
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or
                                   DefinitionPackValidationException or CryptographicException or Microsoft.Data.Sqlite.SqliteException or InvalidOperationException)
        {
            StatusText.Text = $"Preview unavailable. {ex.Message}";
        }
        finally { PreviewButton.IsEnabled = true; }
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
            var selectedRows = rows.Where(row => row.Include).ToArray();
            foreach (var row in selectedRows) CnaAdvisoryReview.VerifyCurrent(cache, row.Candidate);
            var selected = selectedRows.Select(row => row.ToRule()).ToList();
            if (selected.GroupBy(rule => (rule.Id, rule.Match.SoftwareName?.ToUpperInvariant(), rule.Match.MinVersion, rule.Match.MaxVersion)).Any(group => group.Count() > 1))
                throw new DefinitionPackValidationException("Remove duplicate selected rules for the same CVE, product and range.");
            if (selected.Count == 0)
            {
                StatusText.Text = "Select at least one reviewed rule.";
                return;
            }

            if (MessageBox.Show(this,
                    $"Sign and install {selected.Count} reviewed rule(s) for {days} day(s) as {App.Session.Name}?",
                    "Confirm definition publication", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK)
                return;
            foreach (var row in selectedRows) CnaAdvisoryReview.VerifyCurrent(cache, row.Candidate);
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
                                   DefinitionPackValidationException or InvalidDataException or System.Security.SecurityException or OverflowException)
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
        private const string NumericFormat = "Numeric (1.2.3)";
        private const string VPrefixFormat = "Numeric or V-prefixed (V1.2.3)";
        public string[] VersionFormats { get; } = [NumericFormat, VPrefixFormat];
        private string versionFormat = candidate.Match.VersionScheme == SoftwareRuleMatcher.NumericVPrefix ? VPrefixFormat : NumericFormat;
        public string VersionFormat { get => versionFormat; set => UpdateField(ref versionFormat, value, nameof(VersionFormat)); }
        public IEnumerable<string> ProductNames => Options.Select(option => NvdReviewSuggestions.ProductKey(option.Match))
            .Append(NvdReviewSuggestions.ProductKey(Candidate.Match))
            .OfType<string>().Where(name => !string.IsNullOrWhiteSpace(name))
            .Distinct(StringComparer.OrdinalIgnoreCase);
        public bool HasChoices => Options.Length > 0;
        private void UpdateField(ref string current, string value, string name)
        {
            if (current == (value ?? "")) return;
            current = value ?? "";
            Include = false;
            Notify(name);
        }

        private void Notify(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Label)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Guidance)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(State)));

        }

        private string advisoryUrl = candidate.Match.CandidateOrigin == "CNA record"
            ? CnaAdvisoryReview.RecordUrl(candidate.Id)
            : string.IsNullOrWhiteSpace(candidate.AdvisoryUrl) ? NvdReviewSuggestions.RecordUrl(candidate.Id) : candidate.AdvisoryUrl;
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
                VersionFormat = value.Match.VersionScheme == SoftwareRuleMatcher.NumericVPrefix ? VPrefixFormat : NumericFormat;
            }
        }

        public sealed record ProductOption(RuleMatch Match)
        {
            public override string ToString() =>
                $"{NvdReviewSuggestions.ProductKey(Match)}   {Match.MinVersion} … {Match.MaxVersion}";
        }

        private string notes = "";
        public string Notes { get => notes; set => UpdateField(ref notes, value, nameof(Notes)); }
        private string SignedNotes => Candidate.CandidateCnaDigest is string digest && digest != "UNAVAILABLE"
            ? $"{Notes.Trim()}\nImported CNA record SHA-256: {digest}; selected source: {Candidate.Match.CandidateOrigin ?? "manual"}."
            : Notes.Trim();
        public string Context => $"{Candidate.Severity} · NVD search term {Candidate.Component}\n{SuggestionStatus}\n{string.Join("\n", Candidate.CandidateDiagnostics ?? [])}";
        private string SuggestionStatus => Candidate.Match.CandidateOrigin is string origin
            ? $"Suggested by {origin}. Compare the evidence below."
            : HasChoices
            ? "NVD lists multiple product or version options."
            : string.IsNullOrWhiteSpace(Candidate.Match.SoftwareName)
                ? "No supported product suggestion. Check the source before entering details."
                : string.IsNullOrWhiteSpace(Candidate.Match.MinVersion) && string.IsNullOrWhiteSpace(Candidate.Match.MaxVersion)
                    ? "NVD product suggested. Confirm and enter the affected versions."
                    : "NVD product and versions suggested. Confirm both before signing.";
        public string Label => (string.IsNullOrWhiteSpace(Software) ? Candidate.Component : Software) +
            (Candidate.Match.CandidateOrigin is string origin ? $" ({origin})" : "");
        public bool Complete => Guidance.Length == 0;
        public bool RequiresIndividualReview => Candidate.CandidateDiagnostics is { Length: > 0 } || VersionFormat == VPrefixFormat;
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
                if (!VersionFormats.Contains(VersionFormat)) return "Select a supported installed version format.";
                if (VersionFormat == VPrefixFormat && string.IsNullOrWhiteSpace(Notes))
                    return "Confirm the vendor version ordering and installed version format in the review notes.";
                if (Candidate.CandidateCnaDigest == "UNAVAILABLE") return "Reimport the missing CNA record.";
                if (Candidate.CandidateCnaDigest is not null && string.IsNullOrWhiteSpace(Notes))
                    return "Record how the NVD and CNA evidence supports this selected range.";
                return SignedNotes.Length > 2000 ? "Shorten the notes so the review and source digest fit in 2,000 characters." : "";
            }
        }

        internal SoftwareCveRule ToRule()
        {
            if (Candidate.CandidateCnaDigest is not null && (Candidate.CandidateCnaDigest == "UNAVAILABLE" || string.IsNullOrWhiteSpace(Notes)))
                throw new DefinitionPackValidationException($"{Candidate.Id} requires available CNA evidence and review notes.");
            if (!VersionFormats.Contains(VersionFormat) || (VersionFormat == VPrefixFormat && string.IsNullOrWhiteSpace(Notes)))
                throw new DefinitionPackValidationException($"{Candidate.Id} requires a supported version format and review notes for V-prefixed versions.");
            string software = Software.Trim();
            string minimum = Minimum.Trim();
            string maximum = Maximum.Trim();
            if (software.Length is 0 or > 256 ||
                !DefinitionVersionRange.TryParse(minimum, maximum, out _, out _))
                throw new DefinitionPackValidationException($"{Candidate.Id} needs a software name and a valid version range. Use > for an exclusive minimum or < for an exclusive maximum.");
            if (Advisory.Length > 2048 || !Uri.TryCreate(Advisory.Trim(), UriKind.Absolute, out var advisory) ||
                advisory.Scheme != Uri.UriSchemeHttps || string.IsNullOrWhiteSpace(advisory.Host) || SignedNotes.Length > 2000)
                throw new DefinitionPackValidationException($"{Candidate.Id} needs an HTTPS source URL and at most 2,000 characters of notes.");

            return new SoftwareCveRule
            {
                Id = Candidate.Id,
                Component = software,
                Severity = Candidate.Severity,
                Status = "VendorAdvisory",
                AdvisoryUrl = advisory.AbsoluteUri,
                ReviewNotes = SignedNotes,
                Match = new RuleMatch
                {
                    Type = "installed_software",
                    SoftwareName = software,
                    MinVersion = minimum,
                    MaxVersion = maximum,
                    VersionScheme = VersionFormat == VPrefixFormat ? SoftwareRuleMatcher.NumericVPrefix : null
                }
            };
        }
    }
}
