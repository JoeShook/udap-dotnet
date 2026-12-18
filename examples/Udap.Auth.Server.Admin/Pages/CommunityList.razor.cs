using System.Diagnostics;
using Microsoft.AspNetCore.Components;
using Udap.Auth.Server.Admin.Services;
using Udap.Auth.Server.Admin.Services.State;
using Udap.Auth.Server.Admin.ViewModel;

namespace Udap.Auth.Server.Admin.Pages;

public partial class CommunityList
{

    [Inject]
    AdminDataService AdminData { get; set; }
    
    [Inject]
    CommunityState CommunityState { get; set; }

    [Inject] private NavigationManager Navigation { get; set; }

    private List<string> editEvents = new();
    private string searchString = "";
    private Community communityBeforeEdit;
    private Community? _communityRowInEdit;
    private bool _communityRowIsInEditMode;
    private string? _loadError;
    private ICollection<Community> Communities = new List<Community>();
    private ICollection<IntermediateCertificate>? RootCertificates = new List<IntermediateCertificate>();

    protected override async Task OnInitializedAsync()
    {
        try
        {
            Communities = await AdminData.GetCommunities();
        }
        catch (Exception ex)
        {
            _loadError = ex.GetBaseException().Message;
        }

        CommunityState.SetState(RootCertificates);
    }

    private void EditAnchors(Community context)
    {
        CommunityState.SetState(context);
        Navigation.NavigateTo("/CAEdit");
    }

    private void ClearEventLog()
    {
        editEvents.Clear();
    }

    private void AddEditionEvent(string message)
    {
        editEvents.Add(message);
        StateHasChanged();
    }

    private void BackupItem(object community)
    {
        communityBeforeEdit = new()
        {
            Id = ((Community)community).Id,
            Name = ((Community)community).Name,
            Enabled = ((Community)community).Enabled,
            Default = ((Community)community).Default
        };
        AddEditionEvent($"RowEditPreview event: made a backup of Community {((Community)community).Name}");

        _communityRowIsInEditMode = true;
    }

    // MudTable's RowEditCommit is a synchronous callback: start the save on the renderer's context and
    // report a failure here, where nothing awaits it.
    private void CommitRow(object row) => _ = InvokeAsync(async () =>
    {
        try
        {
            await ItemHasBeenCommitted(row);
        }
        catch (Exception ex)
        {
            Snackbar.Add($"Not saved: {ex.GetBaseException().Message}", MudBlazor.Severity.Error);
            AddEditionEvent($"RowEditCommit event: save failed: {ex.GetBaseException().Message}");
        }
    });

    private async Task ItemHasBeenCommitted(object community)
    {
        var communityView = (Community)community;

        if (communityView.Id > 0)
        {
            await UpdateRecord(communityView);
        }
        else
        {
            // communityView.BeginDate = communityView.Certificate.NotBefore;
            // communityView.EndDate = communityView.Certificate.NotAfter;
            var resultAnchor = await AdminData.Save(communityView);
            AddEditionEvent($"RowEditCommit event: Changes to Community {((Community)community).Name} committed");
            Debug.Assert(_communityRowInEdit != null, nameof(_communityRowInEdit) + " != null");
            _communityRowInEdit.Id = resultAnchor.Id; //bind up the new id...
        }

        _communityRowIsInEditMode = false;
        StateHasChanged();
    }

    private async Task UpdateRecord(Community communityView)
    {
        await AdminData.Update(communityView);
        AddEditionEvent($"RowEditCommit event: Updating anchor {communityView.Name} committed");
    }

    private void ResetItemToOriginalValues(object community)
    {
        if ( community == null ) {
            AddEditionEvent($"RowEditCancel event: Null community.  Probably related data open.");
            return;
        }

        ((Community)community).Id = communityBeforeEdit.Id;
        ((Community)community).Name = communityBeforeEdit.Name;
        ((Community)community).Enabled = communityBeforeEdit.Enabled;
        ((Community)community).Default = communityBeforeEdit.Default;

        AddEditionEvent($"RowEditCancel event: Editing of Community {((Community)community).Name} cancelled");

        _communityRowIsInEditMode = false;
        StateHasChanged();
    }


    public void ShowAnchor(Community community)
    {
        community.ShowAnchors = true;
    }



    private bool FilterFunc(Community community)
    {
        if (string.IsNullOrWhiteSpace(searchString))
            return true;
        if (community.Name.Contains(searchString, StringComparison.OrdinalIgnoreCase))
            return true;        
        return false;
    }
    
    private async Task AddCommunity()
    {
        _communityRowInEdit = new ViewModel.Community();

        Communities.Add(_communityRowInEdit);
        await Task.Delay(1);
        StateHasChanged();

        // await Js.InvokeVoidAsync("UdapAdmin.setFocus", "AnchorId:0");

        // StateHasChanged();
    }
}

