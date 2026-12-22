#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Udap.UI.AspNetIdentity.Accounts;
using Udap.UI.Pages;

namespace Udap.Auth.Server.Pages.UdapAccount.ConfirmEmail;

/// <summary>Where the link in the confirmation email lands.</summary>
[SecurityHeaders]
[AllowAnonymous]
public class Index : PageModel
{
    private readonly IUdapAccountService? _accounts;

    public Index(IUdapAccountService? accounts = null)
    {
        _accounts = accounts;
    }

    public bool Confirmed { get; private set; }

    public async Task<IActionResult> OnGet(string? userId, string? token)
    {
        if (_accounts == null)
        {
            return NotFound();
        }

        Confirmed = await _accounts.ConfirmEmailAsync(userId, token, HttpContext.RequestAborted);

        return Page();
    }
}
