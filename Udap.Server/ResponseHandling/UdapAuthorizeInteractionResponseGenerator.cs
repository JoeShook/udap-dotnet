#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityModel;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.ResponseHandling;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Validation;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Udap.Server.Configuration;
using Udap.Server.Services;

namespace Udap.Server.ResponseHandling;

/// <summary>
/// When a pushed authorization request carried a <c>udap-user-id-token</c> that this server verified, sends
/// the browser to <see cref="UserIdTokenOptions.SignInPath"/> instead of the login page, so the user is signed
/// in from that identity and is not asked for credentials again.
/// </summary>
/// <remarks>
/// The login page is still used when the client asked for it (<c>prompt=login</c> or
/// <c>prompt=select_account</c>), when the user already has a session that does not satisfy the request,
/// and whenever <see cref="UserIdTokenOptions.SignInUser"/> is off. Consent is not affected.
/// </remarks>
public class UdapAuthorizeInteractionResponseGenerator : AuthorizeInteractionResponseGenerator
{
    private readonly IOptionsMonitor<UserIdTokenOptions> _userIdTokenOptions;
    private readonly TimeProvider _timeProvider;

    public UdapAuthorizeInteractionResponseGenerator(
        IdentityServerOptions options,
        TimeProvider timeProvider,
        ILogger<AuthorizeInteractionResponseGenerator> logger,
        IConsentService consent,
        IProfileService profile,
        IOptionsMonitor<UserIdTokenOptions> userIdTokenOptions)
        : base(options, timeProvider, logger, consent, profile)
    {
        _userIdTokenOptions = userIdTokenOptions;
        _timeProvider = timeProvider;
    }

    protected override async Task<InteractionResponse> ProcessLoginAsync(ValidatedAuthorizeRequest request, CancellationToken ct)
    {
        // Read before the base class runs: it removes the prompt once it has acted on it.
        var clientAskedForLogin = request.PromptModes.Contains(OidcConstants.PromptModes.Login) ||
                                  request.PromptModes.Contains(OidcConstants.PromptModes.SelectAccount);

        var response = await base.ProcessLoginAsync(request, ct);

        if (!response.IsLogin || clientAskedForLogin)
        {
            return response;
        }

        var options = _userIdTokenOptions.CurrentValue;

        if (!options.Enabled || !options.SignInUser || string.IsNullOrEmpty(options.SignInPath))
        {
            return response;
        }

        // Only pushed parameters are trusted: the same entry on a front-channel request means nothing.
        if (request.AuthorizeRequestType != AuthorizeRequestType.AuthorizeWithPushedParameters)
        {
            return response;
        }

        // A session exists and still does not satisfy the request (max_age, an identity provider restriction).
        // Signing in from the pushed identity again would not change that, so the login page decides.
        if (request.Subject?.Identity?.IsAuthenticated == true)
        {
            return response;
        }

        var identity = DefaultPushedUserIdentityService.Read(
            request.Raw.Get(Constants.PushedAuthorization.UserIdentityParameter),
            request.ClientId ?? string.Empty,
            options,
            _timeProvider,
            Logger);

        if (identity == null)
        {
            return response;
        }

        Logger.LogInformation(
            "Signing the user in from the ID token verified at the pushed authorization endpoint for client_id {ClientId}",
            request.ClientId);

        return new InteractionResponse { RedirectUrl = options.SignInPath };
    }
}
