// Runs before first paint: colour the page in the theme it will open in, so nothing flashes.
// The key and its values match MainLayout.razor.
try {
    var saved = localStorage.getItem('udap-admin-theme');
    var dark = saved === 'dark' || (saved !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.style.backgroundColor = dark ? '#32333d' : '#ffffff';
    document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
} catch (e) { }
