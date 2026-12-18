#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using Duende.IdentityModel;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Udap.Server.Configuration;

namespace Udap.Server.Validation.Default;

/// <summary>
/// Verifies a <c>udap-user-id-token</c> ID token against <see cref="UserIdTokenOptions"/>: its issuer must be one
/// of the trusted issuers, it must be signed by a key from that issuer's OpenID Connect discovery document with
/// an accepted asymmetric algorithm, it must be within its lifetime (and <see cref="UserIdTokenOptions.MaxTokenAge"/>),
/// its audience must be one the issuer's entry accepts, and it must name a subject.
/// </summary>
public class DefaultUserIdTokenValidator : IUserIdTokenValidator
{
    /// <summary>Name of the HttpClient used to read issuer discovery documents and keys.</summary>
    public const string HttpClientName = "Udap.Server.UserIdTokenIssuer";

    private readonly IOptionsMonitor<UserIdTokenOptions> _options;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly TimeProvider _clock;
    private readonly ILogger<DefaultUserIdTokenValidator> _logger;
    private readonly ConcurrentDictionary<string, ConfigurationManager<OpenIdConnectConfiguration>> _configurations = new(StringComparer.Ordinal);

    public DefaultUserIdTokenValidator(
        IOptionsMonitor<UserIdTokenOptions> options,
        IHttpClientFactory httpClientFactory,
        TimeProvider clock,
        ILogger<DefaultUserIdTokenValidator> logger)
    {
        _options = options;
        _httpClientFactory = httpClientFactory;
        _clock = clock;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<UserIdTokenValidationResult> ValidateAsync(UserIdTokenValidationContext context, CancellationToken ct = default)
    {
        var options = _options.CurrentValue;
        var idToken = context.Extension.IdToken;
        var handler = new JsonWebTokenHandler();

        if (string.IsNullOrWhiteSpace(idToken) || !handler.CanReadToken(idToken))
        {
            return Reject("id_token is not a signed JWT");
        }

        string issuer;
        try
        {
            issuer = handler.ReadJsonWebToken(idToken).Issuer;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not read the udap-user-id-token id_token from client {ClientId}", context.ClientId);
            return Reject("id_token is not a signed JWT");
        }

        var trusted = options.TrustedIssuers.FirstOrDefault(i => string.Equals(i.Issuer, issuer, StringComparison.Ordinal));
        if (string.IsNullOrEmpty(issuer) || trusted == null)
        {
            _logger.LogWarning("udap-user-id-token id_token issuer {Issuer} from client {ClientId} is not a trusted issuer", issuer, context.ClientId);
            return Reject("id_token issuer is not trusted");
        }

        OpenIdConnectConfiguration configuration;
        try
        {
            configuration = await GetConfigurationManager(issuer, options).GetConfigurationAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not read the signing keys of id_token issuer {Issuer}", issuer);
            return Reject("id_token issuer keys could not be read");
        }

        var now = _clock.GetUtcNow();
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = issuer,
            ValidateIssuer = true,
            IssuerSigningKeys = configuration.SigningKeys,
            ValidateIssuerSigningKey = true,
            RequireSignedTokens = true,
            ValidAlgorithms = (options.ValidAlgorithms ?? UserIdTokenOptions.DefaultAlgorithms).Where(IsAsymmetric).ToList(),
            RequireExpirationTime = true,
            ValidateLifetime = true,
            // The lifetime is checked against the host's clock, so it can be controlled in tests.
            LifetimeValidator = (notBefore, expires, _, _) =>
                expires.HasValue
                && now.UtcDateTime < expires.Value.Add(options.ClockSkew)
                && (!notBefore.HasValue || now.UtcDateTime >= notBefore.Value.Subtract(options.ClockSkew)),
            ValidateAudience = trusted.Audiences.Count > 0,
            ValidAudiences = trusted.Audiences
        };

        var result = await handler.ValidateTokenAsync(idToken, parameters);
        if (!result.IsValid)
        {
            _logger.LogWarning(result.Exception, "udap-user-id-token id_token from {Issuer} presented by client {ClientId} failed validation", issuer, context.ClientId);
            return Reject("id_token is not valid");
        }

        var token = (JsonWebToken)result.SecurityToken;

        if (string.IsNullOrEmpty(token.Subject))
        {
            return Reject("id_token has no sub");
        }

        if (options.MaxTokenAge is { } maxAge)
        {
            if (token.IssuedAt == DateTime.MinValue || now.UtcDateTime - token.IssuedAt > maxAge + options.ClockSkew)
            {
                _logger.LogWarning("udap-user-id-token id_token from {Issuer} presented by client {ClientId} is older than {MaxAge}", issuer, context.ClientId, maxAge);
                return Reject("id_token is too old");
            }
        }

        return UserIdTokenValidationResult.Success(new PushedUserIdentity
        {
            Issuer = issuer,
            Subject = token.Subject,
            ClientId = context.ClientId,
            Expires = new DateTimeOffset(token.ValidTo, TimeSpan.Zero).ToUnixTimeSeconds(),
            AuthenticationTime = token.TryGetPayloadValue<long>(JwtClaimTypes.AuthenticationTime, out var authTime) ? authTime : null,
            AuthenticationContextClass = token.TryGetPayloadValue<string>(JwtClaimTypes.AuthenticationContextClassReference, out var acr) ? acr : null,
            UseCase = context.Extension.UseCase
        });
    }

    private static bool IsAsymmetric(string algorithm) =>
        !algorithm.StartsWith("HS", StringComparison.OrdinalIgnoreCase)
        && !string.Equals(algorithm, SecurityAlgorithms.None, StringComparison.OrdinalIgnoreCase);

    private ConfigurationManager<OpenIdConnectConfiguration> GetConfigurationManager(string issuer, UserIdTokenOptions options)
    {
        return _configurations.GetOrAdd(issuer, iss =>
        {
            var metadataAddress = iss.TrimEnd('/') + "/.well-known/openid-configuration";
            var retriever = new HttpDocumentRetriever(_httpClientFactory.CreateClient(HttpClientName)) { RequireHttps = options.RequireHttpsMetadata };
            return new ConfigurationManager<OpenIdConnectConfiguration>(metadataAddress, new OpenIdConnectConfigurationRetriever(), retriever);
        });
    }

    private static UserIdTokenValidationResult Reject(string description)
        => UserIdTokenValidationResult.Failure($"Authorization extension 'udap-user-id-token': {description}");
}
