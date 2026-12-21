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
/// A community the identity provider trusts, with its anchors and their intermediates, read-only.
/// </summary>
public class TrustCommunity
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public bool Default { get; set; }
    public List<TrustCertificate> Anchors { get; set; } = [];
    public bool ShowDetails { get; set; }
}

/// <summary>
/// An anchor or an intermediate, as stored: its subject, thumbprint and validity.
/// </summary>
public class TrustCertificate
{
    public string Name { get; set; } = string.Empty;
    public string Thumbprint { get; set; } = string.Empty;
    public DateTime BeginDate { get; set; }
    public DateTime EndDate { get; set; }
    public bool Enabled { get; set; }

    /// <summary>Of an anchor: the intermediates issued under it.</summary>
    public List<TrustCertificate> Intermediates { get; set; } = [];

    public string Status(DateTime utcNow) =>
        !Enabled ? "disabled" : EndDate <= utcNow ? "expired" : BeginDate > utcNow ? "not yet valid" : "valid";
}

/// <summary>
/// A client registered with the identity provider, read-only. Its secrets are not read.
/// </summary>
public class RegisteredClient
{
    public string ClientId { get; set; } = string.Empty;
    public string? ClientName { get; set; }
    public bool Enabled { get; set; }
    public DateTime Created { get; set; }

    /// <summary>When the client last registered again. Null when it registered once.</summary>
    public DateTime? Updated { get; set; }

    public DateTime? LastAccessed { get; set; }
    public string? Issuer { get; set; }
    public string? Community { get; set; }
    public List<string> GrantTypes { get; set; } = [];
    public List<string> Scopes { get; set; } = [];
    public List<string> RedirectUris { get; set; } = [];
    public List<KeyValuePair<string, string>> Properties { get; set; } = [];
    public List<RegisteredClientCertificate> Certificates { get; set; } = [];
    public string? CertificateProblem { get; set; }
    public bool ShowDetails { get; set; }
}

public class RegisteredClientCertificate
{
    public string Subject { get; set; } = string.Empty;
    public string Issuer { get; set; } = string.Empty;
    public string Thumbprint { get; set; } = string.Empty;
    public string KeyAlgorithm { get; set; } = string.Empty;
    public DateTime NotBefore { get; set; }
    public DateTime NotAfter { get; set; }
    public bool IsCurrent { get; set; }
    public DateTime? RetiredUtc { get; set; }
}
