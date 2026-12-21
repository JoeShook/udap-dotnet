#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Idp.Admin.ViewModel;

/// <summary>
/// The numbers on the overview page. A count is null when its table could not be read.
/// </summary>
public class Overview
{
    public string DatabaseProvider { get; set; } = string.Empty;
    public string DatabaseHost { get; set; } = string.Empty;
    public string DatabaseName { get; set; } = string.Empty;
    public int? Users { get; set; }

    /// <summary>Sign-in sessions that have not expired.</summary>
    public int? ActiveSessions { get; set; }

    public int? Grants { get; set; }
    public int? Clients { get; set; }
    public int? Communities { get; set; }
    public int? Anchors { get; set; }
    public int? Intermediates { get; set; }
    public int? SigningKeys { get; set; }
    public IReadOnlyList<string> Problems { get; set; } = [];
}

/// <summary>
/// The newest rows of a table that can grow without limit, and how many rows it has in all.
/// </summary>
public class Listing<T>
{
    public List<T> Items { get; set; } = [];
    public int Total { get; set; }
    public bool Truncated => Total > Items.Count;
}
