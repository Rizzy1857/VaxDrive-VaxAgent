using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDrive.VaxDock.Tests.Services;

public sealed class NvdSnapshotTests
{
    [Fact]
    public void HistoricalWindowsCoverTheEntireGap()
    {
        var from = DateTimeOffset.Parse("2024-01-01T00:00:00Z");
        var to = from.AddDays(371);
        var windows = NvdSyncService.ModificationWindows(from, to).ToArray();
        Assert.Equal(from, windows[0].From);
        Assert.Equal(to, windows[^1].To);
        Assert.All(windows, window => Assert.InRange((window.To - window.From).TotalDays, 1, 90));
        for (int index = 1; index < windows.Length; index++)
            Assert.Equal(windows[index - 1].To, windows[index].From);
    }

    [Fact]
    public void VendorIdentityAndDisjointRangesSurviveButConditionalNodesDoNot()
    {
        using var doc = JsonDocument.Parse("""
            {"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[
              {"vulnerable":true,"criteria":"cpe:2.3:a:vendor_a:product:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0","versionEndExcluding":"2.0"},
              {"vulnerable":true,"criteria":"cpe:2.3:a:vendor_a:product:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0","versionEndIncluding":"3.5"},
              {"vulnerable":true,"criteria":"cpe:2.3:a:vendor_b:product:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0","versionEndExcluding":"2.0"}
            ]}]},{"operator":"AND","nodes":[{"operator":"OR","cpeMatch":[
              {"vulnerable":true,"criteria":"cpe:2.3:a:vendor_c:product:1.0:*:*:*:*:*:*:*"}
            ]}]}]}
            """);
        var result = NvdReviewSuggestions.Analyze(doc.RootElement);
        Assert.Equal(3, result.Options.Count);
        Assert.Equal(2, result.Options.Count(option => NvdReviewSuggestions.ProductKey(option) == "vendor a / product"));
        Assert.Contains(result.Options, option => option.MaxVersion == "<2.0");
        Assert.Contains(result.Diagnostics, message => message.Contains("Conditional"));
    }

    [Fact]
    public async Task FailedRefreshPreservesCandidateAndItsOriginalSource()
    {
        string directory = Directory.CreateTempSubdirectory("nvd-snapshot-").FullName;
        try
        {
            var feed = new Feed();
            using var client = new HttpClient(feed);
            var sync = new NvdSyncService(client, directory, _ => Task.CompletedTask);
            await sync.SyncDefinitionsAsync("");
            string candidate = Assert.Single(Directory.GetFiles(directory, "candidate_*.json"));
            string snapshot = Assert.Single(Directory.GetDirectories(Path.Combine(directory, "nvd-source")));
            string source = Path.Combine(snapshot, "CVE-2025-9001.json");
            byte[] candidateBytes = File.ReadAllBytes(candidate);
            byte[] rawBytes = File.ReadAllBytes(source);
            feed.FailLater = true;
            await Assert.ThrowsAsync<InvalidOperationException>(() => sync.SyncDefinitionsAsync(""));
            Assert.Equal(candidateBytes, File.ReadAllBytes(candidate));
            Assert.Equal(rawBytes, File.ReadAllBytes(source));
            Assert.Single(Directory.GetDirectories(Path.Combine(directory, "nvd-source")));
            Assert.Equal(1, NvdSyncService.RebuildSuggestions(directory));
            Assert.Equal(candidateBytes, File.ReadAllBytes(candidate));
        }
        finally { Directory.Delete(directory, true); }
    }

    private sealed class Feed : HttpMessageHandler
    {
        internal bool FailLater;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string query = request.RequestUri!.Query;
            var single = System.Text.RegularExpressions.Regex.Match(query, @"[?&]cveId=([^&]+)");
            object[] records;
            if (single.Success)
                records = [new { cve = new { id = Uri.UnescapeDataString(single.Groups[1].Value), vulnStatus = "Rejected" } }];
            else if (query.Contains("keywordSearch=Siemens"))
                records = [new { cve = new { id = "CVE-2025-9001", lastModified = FailLater ? "2025-02-02T00:00:00Z" : "2025-02-01T00:00:00Z" } }];
            else if (FailLater && query.Contains("keywordSearch=Mitsubishi"))
                throw new HttpRequestException("Synthetic outage after first page");
            else
                records = [];
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new { totalResults = records.Length, vulnerabilities = records }))
            });
        }
    }
}
