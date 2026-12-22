using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using VaxDrive.Models;
using VaxDrive.VaxDock.Services;
using VaxDrive.VaxDock.Views;
using Xunit;

namespace VaxDrive.VaxDock.Tests.Services;

public sealed class ReviewWorkflowTests
{
    private sealed class Feed : HttpMessageHandler
    {
        internal bool Fail;
        internal bool SecondPage;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (Fail) throw new HttpRequestException("offline");
            string query = request.RequestUri!.Query;
            bool keyword = query.Contains("keywordSearch=Siemens");
            bool second = query.Contains("startIndex=1&");
            SecondPage |= second;
            string id = second ? "CVE-2025-1002" : "CVE-2025-1001";
            var single = System.Text.RegularExpressions.Regex.Match(query, @"[?&]cveId=([^&]+)");
            if (single.Success)
            {
                string rejectedId = Uri.UnescapeDataString(single.Groups[1].Value);
                string rejected = JsonSerializer.Serialize(new { totalResults = 1, vulnerabilities = new[] { new { cve = new { id = rejectedId, vulnStatus = "Rejected" } } } });
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(rejected) });
            }
            string body = JsonSerializer.Serialize(new
            {
                totalResults = keyword ? 2 : 0,
                vulnerabilities = keyword ? new[] { new { cve = new { id } } } : []
            });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }

    [Fact]
    public async Task SyncAndReviewRecoverAfterCloseAndFailedDownload()
    {
        string cache = Directory.CreateTempSubdirectory("dock-review-").FullName;
        try
        {
            var feed = new Feed();
            using var client = new HttpClient(feed);
            var sync = new NvdSyncService(client, cache, _ => Task.CompletedTask);
            await sync.SyncDefinitionsAsync("");
            Assert.True(feed.SecondPage);
            string path = Assert.Single(Directory.GetFiles(cache, "candidate_*.json"));
            byte[] original = File.ReadAllBytes(path);
            feed.Fail = true;
            await Assert.ThrowsAsync<InvalidOperationException>(() => sync.SyncDefinitionsAsync(""));
            Assert.Equal(original, File.ReadAllBytes(path));

            var candidate = JsonSerializer.Deserialize<DefinitionPack>(original)!;
            candidate.SoftwareCveRules[0].Match.SoftwareName = "fixture_engineering_suite";
            original = JsonSerializer.SerializeToUtf8Bytes(candidate);
            File.WriteAllBytes(path, original);
            var completed = new TaskCompletionSource();
            var thread = new Thread(() =>
            {
                try
                {
                    var application = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
                    foreach (string name in new[] { "BgDarkBrush", "BorderBrush", "TextMutedBrush" })
                        application.Resources[name] = Brushes.Black;
                    ReviewDefinitionsWindow Open()
                    {
                        var view = new ReviewDefinitionsWindow(cache, DockSession.Engineering, ["Fixture Engineering Suite"])
                        {
                            ShowInTaskbar = false, Opacity = 0
                        };
                        view.Show();
                        Assert.Equal(2, view.Rules.Items.Count);
                        return view;
                    }

                    var first = Open();
                    Assert.True(first.InventoryOnly.IsEnabled);
                    first.InventoryOnly.IsChecked = true;
                    first.InventoryOnly.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                    Assert.Single(first.Rules.Items);
                    first.InventoryOnly.IsChecked = false;
                    first.InventoryOnly.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                    Assert.Equal(2, first.Rules.Items.Count);
                    first.ValidityDays.Text = "17";
                    dynamic row = first.Rules.Items[0];
                    var type = row.GetType();
                    type.GetProperty("Notes").SetValue(row, "Reviewed");
                    type.GetProperty("Include").SetValue(row, true);
                    first.Close();
                    var reopened = Open();
                    object saved = reopened.Rules.Items[0];
                    Assert.Equal("17", reopened.ValidityDays.Text);
                    Assert.Equal("Reviewed", saved.GetType().GetProperty("Notes")!.GetValue(saved));
                    Assert.Equal(true, saved.GetType().GetProperty("Include")!.GetValue(saved));
                    reopened.Close();

                    var pack = JsonSerializer.Deserialize<DefinitionPack>(original)!;
                    pack.SoftwareCveRules[0].Severity = "HIGH";
                    File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(pack));
                    var changed = Open();
                    object updated = changed.Rules.Items[0];
                    Assert.Equal(false, updated.GetType().GetProperty("Include")!.GetValue(updated));
                    changed.Close();
                    application.Shutdown();
                    completed.SetResult();
                }
                catch (Exception error) { completed.SetException(error); }
            });
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            await completed.Task.WaitAsync(TimeSpan.FromSeconds(20));
        }
        finally { Directory.Delete(cache, true); }
    }
}
