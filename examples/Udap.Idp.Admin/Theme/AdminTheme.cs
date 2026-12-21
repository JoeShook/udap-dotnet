#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using MudBlazor;

namespace Udap.Idp.Admin.Theme;

/// <summary>
/// The look of the admin tool, in one place: this theme (MainLayout hands it to MudThemeProvider) and
/// wwwroot/css/admin.css. Plain MudBlazor for now; change the look here and nowhere else.
/// </summary>
public static class AdminTheme
{
    public const string AppName = "Kappi Admin";

    public static readonly MudTheme Theme = new();

    /// <summary>How every page shows a UTC time.</summary>
    public static string Utc(DateTime? value) => value?.ToString("yyyy-MM-dd HH:mm") ?? string.Empty;

    public static string Date(DateTime value) => value.ToString("yyyy-MM-dd");
}
