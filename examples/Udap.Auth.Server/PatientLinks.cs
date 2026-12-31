#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Udap.Server.Smart;

namespace Udap.Auth.Server;

/// <summary>
/// Ties users to their patient record at startup, from configuration:
/// <code>"SmartPatientContext": { "Users": { "alicenewman@example.com": "the-Patient-id" } }</code>
/// A Patient id belongs to one FHIR store, so it is a deployment setting and not part of the test users.
/// A user who already has a patient keeps it: the admin tool's choice is not overwritten by a restart.
/// </summary>
public static class PatientLinks
{
    public const string UsersSection = "SmartPatientContext:Users";

    public static async Task SeedPatientLinksAsync(this IServiceProvider services, IConfiguration configuration)
    {
        var links = configuration.GetSection(UsersSection).GetChildren().ToList();

        if (links.Count == 0)
        {
            return;
        }

        await using var scope = services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(PatientLinks));

        foreach (var link in links)
        {
            var patient = link.Value;

            if (!SmartLaunchContext.IsFhirId(patient))
            {
                logger.LogWarning("{Section}:{User} is not a FHIR id and is ignored", UsersSection, link.Key);
                continue;
            }

            var user = await users.FindByNameAsync(link.Key);

            if (user == null)
            {
                logger.LogWarning("{Section}:{User} names no user and is ignored", UsersSection, link.Key);
                continue;
            }

            var claims = await users.GetClaimsAsync(user);

            if (claims.Any(c => c.Type == SmartLaunchContext.Patient))
            {
                continue;
            }

            var result = await users.AddClaimAsync(user, new Claim(SmartLaunchContext.Patient, patient!));

            if (!result.Succeeded)
            {
                throw new InvalidOperationException(
                    $"Could not tie {link.Key} to a patient: {string.Join("; ", result.Errors.Select(e => e.Description))}");
            }
        }
    }
}
