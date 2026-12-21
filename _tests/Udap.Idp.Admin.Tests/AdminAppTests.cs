#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Shouldly;
using Udap.Idp.Admin.Security;

namespace Udap.Idp.Admin.Tests;

/// <summary>
/// The whole app, started the way Program.cs starts it, on a loopback port with an in-memory database:
/// what it refuses to start on, what it turns away, and that every page renders.
/// </summary>
public class AdminAppTests : IDisposable
{
    private const string Audience = "/projects/123456789012/locations/us-west1/services/udap-idp-admin";
    private const string KeyId = "test-key-1";

    private readonly ECDsa _googleKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose() => _googleKey.Dispose();

    private static Dictionary<string, string?> Iap(params string[] allowedEmails)
    {
        var settings = new Dictionary<string, string?>
        {
            ["AdminAccess:RequireIap"] = "true",
            ["AdminAccess:IapAudience"] = Audience
        };

        for (var i = 0; i < allowedEmails.Length; i++)
        {
            settings[$"AdminAccess:AllowedEmails:{i}"] = allowedEmails[i];
        }

        return settings;
    }

    private static readonly Dictionary<string, string?> NoIap = new() { ["AdminAccess:RequireIap"] = "false" };

    [Fact]
    public void WithoutADatabase_DoesNotStart()
    {
        var builder = Builder("Development", NoIap);
        builder.Configuration["ConnectionStrings:DefaultConnection"] = "";

        Should.Throw<InvalidOperationException>(() => builder.AddIdpAdmin())
            .Message.ShouldContain("ConnectionStrings:DefaultConnection");
    }

    [Fact]
    public void AsShipped_DoesNotStart()
    {
        // appsettings.json alone: IAP required, no audience, nobody allowed.
        var builder = Builder("Production", []);

        Should.Throw<InvalidOperationException>(() => builder.AddIdpAdmin(InMemory()))
            .Message.ShouldContain("IapAudience");
    }

    [Fact]
    public void WithoutIap_StartsOnlyInDevelopmentOrByOptIn()
    {
        Should.Throw<InvalidOperationException>(() => Builder("Production", NoIap).AddIdpAdmin(InMemory()))
            .Message.ShouldContain("RequireIap");

        Should.NotThrow(() => Builder("Development", NoIap).AddIdpAdmin(InMemory()));

        var optIn = new Dictionary<string, string?>(NoIap) { ["AdminAccess:AllowAnonymousLocal"] = "true" };
        Should.NotThrow(() => Builder("Production", optIn).AddIdpAdmin(InMemory()));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/Users")]
    [InlineData("/Sessions")]
    [InlineData("/Grants")]
    [InlineData("/Clients")]
    [InlineData("/Communities")]
    [InlineData("/SigningKeys")]
    [InlineData("/css/admin.css")]
    [InlineData("/favicon.ico")]
    [InlineData("/_blazor")]
    [InlineData("/no-such-page")]
    public async Task WithIap_AnonymousRequest_IsTurnedAway(string path)
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);

        (await client.GetAsync(path)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task WithIap_BlazorNegotiate_IsTurnedAway()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);

        (await client.PostAsync("/_blazor/negotiate?negotiateVersion=1", null)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task WithIap_UnsignedIapHeaders_AreTurnedAway()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);
        client.DefaultRequestHeaders.Add("x-goog-authenticated-user-email", "accounts.google.com:admin@example.com");

        (await client.GetAsync("/Users")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task WithIap_AssertionSignedByAnotherKey_IsTurnedAway()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        client.DefaultRequestHeaders.Add(IapDefaults.HeaderName, Sign("admin@example.com", otherKey));

        (await client.GetAsync("/Users")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task WithIap_SignedInUserNotOnTheList_IsForbidden()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);
        client.DefaultRequestHeaders.Add(IapDefaults.HeaderName, Sign("stranger@example.com"));

        (await client.GetAsync("/Users")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await client.GetAsync("/css/admin.css")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task WithIap_AllowedUser_GetsThePagesAndIsNamed()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);
        client.DefaultRequestHeaders.Add(IapDefaults.HeaderName, Sign("Admin@Example.com"));

        var response = await client.GetAsync("/Users");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var html = await response.Content.ReadAsStringAsync();
        html.ShouldContain("alice@example.com");
        html.ShouldContain("Admin@Example.com");
        html.ShouldNotContain("No sign-in (local)");

        (await client.GetAsync("/css/admin.css")).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    /// <summary>
    /// The users' context comes from a library that also carries the identity provider's sign-in pages.
    /// </summary>
    [Theory]
    [InlineData("/Account/Login")]
    [InlineData("/Account/Create")]
    [InlineData("/Account/Logout")]
    [InlineData("/Consent")]
    [InlineData("/Diagnostics")]
    [InlineData("/ServerSideSessions")]
    [InlineData("/ExternalLogin/Challenge")]
    public async Task TheIdentityProvidersOwnPages_AreNotServed(string path)
    {
        await using var app = await Start("Development", NoIap);
        using var client = Client(app);

        var response = await client.GetAsync(path);

        // The Blazor router answers an address it does not know with its own "nothing at this address" page.
        var html = await response.Content.ReadAsStringAsync();
        html.ShouldContain("nothing at this address");
        html.ShouldNotContain("password", Case.Insensitive);
    }

    [Fact]
    public async Task Version_IsTheOneAnonymousEndpoint()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);

        var response = await client.GetAsync("/version");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).ShouldContain("Udap.Idp.Admin");
    }

    [Theory]
    [InlineData("/", "Active sessions")]
    [InlineData("/Users", "Alice Newman", "external provider", "locked out until 2026-12-20 12:04 UTC")]
    [InlineData("/Sessions", "A3F1E0D9C8B7A695", "Bob Smith")]
    [InlineData("/Grants", "user_consent", "refresh_token", "consumed")]
    [InlineData("/Clients", "Example Auth Server", "udap://Provider1")]
    [InlineData("/Communities", "udap://Provider1", "CN=Example Issuing CA, O=Example", "expired")]
    [InlineData("/SigningKeys", "6E1A2B3C4D5E6F708192A3B4C5D6E7F8", "RS256")]
    public async Task EveryPage_RendersItsData(string path, params string[] expected)
    {
        await using var app = await Start("Development", NoIap, new TestData.FixedTime());
        using var client = Client(app);

        var response = await client.GetAsync(path);

        var html = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
        response.StatusCode.ShouldBe(HttpStatusCode.OK, html);
        html.ShouldContain("No sign-in (local)");
        html.ShouldNotContain("could not be read");

        foreach (var text in expected)
        {
            html.ShouldContain(text);
        }

        // Nothing a page shows comes from a column that holds a secret or a token.
        html.ShouldNotContain("not read");
        html.ShouldNotContain("placeholder, never shown");
        html.ShouldNotContain("session-key-");
        html.ShouldNotContain("grant-key-");
    }

    private static WebApplicationBuilder Builder(string environment, Dictionary<string, string?> settings)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = environment,
            ApplicationName = typeof(Program).Assembly.GetName().Name,
            ContentRootPath = AppFolder()
        });

        builder.Configuration.AddInMemoryCollection(settings);
        builder.WebHost.UseUrls("http://127.0.0.1:0");

        return builder;
    }

    /// <summary>The app's project folder, for its appsettings.json and wwwroot as they are in the repository.</summary>
    private static string AppFolder()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);

        while (folder != null && !File.Exists(Path.Combine(folder.FullName, "Udap.sln")))
        {
            folder = folder.Parent;
        }

        folder.ShouldNotBeNull("Udap.sln was not found above the test's folder.");

        return Path.Combine(folder.FullName, "examples", "Udap.Idp.Admin");
    }

    private static Action<DbContextOptionsBuilder> InMemory()
    {
        var database = Guid.NewGuid().ToString();

        return b => b.UseInMemoryDatabase(database);
    }

    private async Task<WebApplication> Start(string environment, Dictionary<string, string?> settings, TimeProvider? clock = null)
    {
        var builder = Builder(environment, settings);

        if (clock != null)
        {
            builder.Services.AddSingleton(clock);
        }

        builder.AddIdpAdmin(InMemory());

        // Google's keys are this test's key: nothing is fetched.
        builder.Services.AddSingleton<IIapSigningKeyProvider>(new StaticKeyProvider(PublicJwk(_googleKey)));

        var app = builder.Build().ConfigurePipeline();
        await TestData.SeedAsync(app.Services);
        await app.StartAsync();

        return app;
    }

    private static HttpClient Client(WebApplication app)
    {
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();

        return new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { BaseAddress = new Uri(address) };
    }

    /// <summary>An assertion as IAP signs one.</summary>
    private string Sign(string email, ECDsa? signingKey = null)
    {
        var claims = new Dictionary<string, object>
        {
            ["iss"] = IapDefaults.Issuer,
            ["aud"] = Audience,
            ["sub"] = "accounts.google.com:1234567890",
            ["email"] = email,
            ["iat"] = EpochTime.GetIntDate(DateTime.UtcNow.AddSeconds(-5)),
            ["exp"] = EpochTime.GetIntDate(DateTime.UtcNow.AddMinutes(10))
        };

        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Claims = claims,
            SigningCredentials = new SigningCredentials(
                new ECDsaSecurityKey(signingKey ?? _googleKey) { KeyId = KeyId }, SecurityAlgorithms.EcdsaSha256)
        });
    }

    private static SecurityKey PublicJwk(ECDsa key)
    {
        var parameters = key.ExportParameters(includePrivateParameters: false);

        return new JsonWebKey
        {
            Kty = JsonWebAlgorithmsKeyTypes.EllipticCurve,
            Crv = JsonWebKeyECTypes.P256,
            Alg = SecurityAlgorithms.EcdsaSha256,
            Use = JsonWebKeyUseNames.Sig,
            Kid = KeyId,
            X = Base64UrlEncoder.Encode(parameters.Q.X),
            Y = Base64UrlEncoder.Encode(parameters.Q.Y)
        };
    }

    private sealed class StaticKeyProvider(params SecurityKey[] keys) : IIapSigningKeyProvider
    {
        public Task<IReadOnlyCollection<SecurityKey>> GetKeysAsync(bool refresh, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<SecurityKey>>(keys);
    }
}
