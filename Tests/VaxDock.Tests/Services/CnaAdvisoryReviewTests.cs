using System.Net;
using System.Net.Http;
using System.IO;
using System.Text;
using VaxDrive.Models;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDrive.VaxDock.Tests.Services;

public sealed class CnaAdvisoryReviewTests
{
    private const string Id = "CVE-2025-12345";

    private static byte[] Record(string versions, string extraProduct = "", string state = "PUBLISHED", string vendor = "Example") => Encoding.UTF8.GetBytes($$$$"""
        {"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"{{{{Id}}}}","state":"{{{{state}}}}"},"containers":{"cna":{
        "affected":[{"vendor":"{{{{vendor}}}}","product":"Engineering Suite","defaultStatus":"unaffected","versions":[{{{{versions}}}}]{{{{extraProduct}}}}}],
        "references":[{"url":"https://example.test/advisory"}]}}}
        """);

    [Theory]
    [InlineData("unknown")]
    [InlineData("n/a")]
    [InlineData("   ")]
    public void UnknownVendorDoesNotProduceAnIdentitySuggestion(string vendor)
    {
        var result = CnaAdvisoryReview.Analyze(Record("""{"version":"1.2.3","status":"affected"}""", vendor: vendor), Id);
        Assert.Empty(result.Options);
    }

    [Fact]
    public void SiemensCustomPrefixedNumericBoundsRequireTheExplicitVersionScheme()
    {
        var result = CnaAdvisoryReview.Analyze(Record(
            """{"version":"0","lessThan":"V3.5.8.2","versionType":"custom","status":"affected"}""", vendor: "Siemens"), Id);
        var rule = Assert.Single(result.Options);
        Assert.Equal("", rule.MinVersion);
        Assert.Equal("<3.5.8.2", rule.MaxVersion);
        Assert.Equal(SoftwareRuleMatcher.NumericVPrefix, rule.VersionScheme);
        Assert.Contains(result.Evidence, line => line.Contains("Confirm the installed version format"));
        Assert.Equal(SoftwareRuleMatch.Match, SoftwareRuleMatcher.Evaluate(rule,
            new SoftwareEntry { DisplayName = "Engineering Suite", DisplayVersion = "V3.5.8.1" }));
        Assert.Equal(SoftwareRuleMatch.NoMatch, SoftwareRuleMatcher.Evaluate(rule,
            new SoftwareEntry { DisplayName = "Engineering Suite", DisplayVersion = "V3.5.8.2" }));
        Assert.Equal(SoftwareRuleMatch.UnsupportedVersion, SoftwareRuleMatcher.Evaluate(rule,
            new SoftwareEntry { DisplayName = "Engineering Suite", DisplayVersion = "V3.5.8.1-beta" }));
        Assert.Empty(CnaAdvisoryReview.Analyze(Record(
            """{"version":"0","lessThan":"V3.5.8.2","versionType":"custom","status":"affected"}"""), Id).Options);
    }

    [Theory]
    [InlineData("Versions 10.97 to 10.97.1", "10.97", "10.97.1")]
    [InlineData("versions 11.03 and prior", "", "11.03")]
    public void MitsubishiExplicitNumericTextRangesAreReviewSuggestions(string text, string lower, string upper)
    {
        var result = CnaAdvisoryReview.Analyze(Record(
            $$"""{"version":"{{text}}","status":"affected"}""", vendor: "Mitsubishi Electric Corporation"), Id);
        var rule = Assert.Single(result.Options);
        Assert.Equal(lower, rule.MinVersion);
        Assert.Equal(upper, rule.MaxVersion);
        Assert.Null(rule.VersionScheme);
        Assert.Contains(result.Evidence, line => line.Contains("Confirm the original advisory"));
    }

    [Fact]
    public async Task FetchUsesOfficialCveListAndFailedRequestPreservesPreviousEvidence()
    {
        string directory = Directory.CreateTempSubdirectory("cna-fetch-").FullName;
        try
        {
            byte[] bytes = Record("""{"version":"2.0","status":"affected"}""");
            var handler = new CveFeed(bytes);
            using var client = new HttpClient(handler);
            var result = await CnaAdvisoryReview.FetchAsync(client, directory, Id, CancellationToken.None);
            Assert.Single(result.Options);
            Assert.Equal("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2025/12xxx/CVE-2025-12345.json", handler.RequestUri);
            handler.Fail = true;
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                CnaAdvisoryReview.FetchAsync(client, directory, Id, CancellationToken.None));
            Assert.Equal(bytes, File.ReadAllBytes(CnaAdvisoryReview.SavedPath(directory, Id)));
        }
        finally { Directory.Delete(directory, true); }
    }

    private sealed class CveFeed(byte[] bytes) : HttpMessageHandler
    {
        internal bool Fail;
        internal string? RequestUri;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            RequestUri = request.RequestUri!.AbsoluteUri;
            Assert.Null(request.Headers.Authorization);
            return Task.FromResult(new HttpResponseMessage(Fail ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(bytes)
            });
        }
    }

    [Fact]
    public void PreservesExactInclusiveExclusiveAndOpenBounds()
    {
        byte[] data = Record("""
            {"version":"0","lessThan":"1.2.0","versionType":"semver","status":"affected"},
            {"version":"1.2.0","status":"unaffected"},
            {"version":"2.0.0","lessThanOrEqual":"2.3.0","versionType":"semver","status":"affected"},
            {"version":"3.0.0","status":"affected"},
            {"version":"4.0.0","lessThan":"*","versionType":"semver","status":"affected"}
            """);
        var result = CnaAdvisoryReview.Analyze(data, Id);
        Assert.Equal(4, result.Options.Length);
        Assert.Equal(("", "<1.2.0"), (result.Options[0].MinVersion, result.Options[0].MaxVersion));
        Assert.Equal(("2.0.0", "2.3.0"), (result.Options[1].MinVersion, result.Options[1].MaxVersion));
        Assert.Equal(("3.0.0", "3.0.0"), (result.Options[2].MinVersion, result.Options[2].MaxVersion));
        Assert.Equal(("4.0.0", ""), (result.Options[3].MinVersion, result.Options[3].MaxVersion));
        Assert.Contains(result.Evidence, line => line.Contains("1.2.0: unaffected"));
        Assert.Contains("https://example.test/advisory", result.References);
    }

    [Theory]
    [InlineData("""{"version":"1.0","lessThan":"2.0","versionType":"custom","status":"affected"}""", "")]
    [InlineData("""{"version":"1.0","lessThan":"2.0","versionType":"semver","status":"affected","changes":[{"at":"1.5","status":"unaffected"}]}""", "")]
    [InlineData("""{"version":"1.0","lessThan":"2.0","versionType":"semver","status":"affected"}""", ""","platforms":["Windows"]""")]
    [InlineData("""{"version":"1.0","lessThan":"2.0","versionType":"semver","status":"affected"},{"version":"1.5","status":"unaffected"}""", "")]
    public void ComplexApplicabilityDoesNotGenerateBroadRules(string versions, string productExtra)
    {
        var result = CnaAdvisoryReview.Analyze(Record(versions, productExtra), Id);
        Assert.Empty(result.Options);
        Assert.Contains(result.Evidence, line => line.Contains("Manual review required"));
    }

    [Fact]
    public void RejectsWrongCveAndRejectedRecordAndRetainsPreviousImportedBytes()
    {
        string directory = Directory.CreateTempSubdirectory("cna-review-").FullName;
        try
        {
            string input = Path.Combine(directory, "input.json");
            byte[] valid = Record("""{"version":"2.0","status":"affected"}""");
            File.WriteAllBytes(input, valid);
            var result = CnaAdvisoryReview.Import(input, directory, Id);
            Assert.Single(result.Options);
            File.WriteAllBytes(input, Record("""{"version":"2.0","status":"affected"}""", state: "REJECTED"));
            Assert.Throws<InvalidDataException>(() => CnaAdvisoryReview.Import(input, directory, Id));
            Assert.Equal(valid, File.ReadAllBytes(CnaAdvisoryReview.SavedPath(directory, Id)));
            var reviewed = new SoftwareCveRule { Id = Id, CandidateCnaDigest = result.Digest };
            CnaAdvisoryReview.VerifyCurrent(directory, reviewed);
            File.WriteAllBytes(input, Record("""{"version":"3.0","status":"affected"}"""));
            CnaAdvisoryReview.Import(input, directory, Id);
            Assert.Throws<VaxDrive.Shared.Definitions.DefinitionPackValidationException>(() => CnaAdvisoryReview.VerifyCurrent(directory, reviewed));
            Assert.Throws<InvalidDataException>(() => CnaAdvisoryReview.Analyze(valid, "CVE-2025-99999"));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void ReconciliationKeepsBothSourcesAndMarksDifferentRangesForReview()
    {
        var rule = new SoftwareCveRule { Id = Id, Match = new RuleMatch { Type = "unreviewed",
            CandidateVendor = "Example", SoftwareName = "Engineering Suite", MinVersion = "1.0", MaxVersion = "<2.0" } };
        var analysis = CnaAdvisoryReview.Analyze(Record("""{"version":"1.0","lessThan":"1.5","versionType":"semver","status":"affected"}"""), Id);
        CnaAdvisoryReview.Enrich(rule, analysis);
        Assert.Equal(analysis.Digest, rule.CandidateCnaDigest);
        Assert.Equal(2, rule.CandidateOptions!.Length);
        Assert.Equal("NVD", rule.CandidateOptions[0].CandidateOrigin);
        Assert.Equal("CNA record", rule.CandidateOptions[1].CandidateOrigin);
        Assert.Contains(rule.CandidateDiagnostics!, message => message.Contains("differ"));
        Assert.Equal("<2.0", rule.CandidateOptions[0].MaxVersion);
        Assert.Equal("<1.5", rule.CandidateOptions[1].MaxVersion);
    }
}
