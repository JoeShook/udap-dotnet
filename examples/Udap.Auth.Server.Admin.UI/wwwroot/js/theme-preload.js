// Runs before first paint: colour the page in the theme it will open in, so nothing flashes.
// The storage key is AuthAdminUI.ThemeStorageName.
(function () {
    try {
        var key = 'udap-auth-admin-theme';
        var saved = JSON.parse(localStorage.getItem(key) || 'null');
        // The theme component saves the accent colour beside the mode and puts a saved one back over the
        // app's own, so a browser that last saw an earlier accent would keep it. Only the mode is kept.
        if (saved && (saved.primaryColor || saved.neutralColor)) {
            saved = { mode: saved.mode };
            localStorage.setItem(key, JSON.stringify(saved));
        }
        var mode = saved && saved.mode;
        var dark = mode === 'dark' || (mode !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches);
        var root = document.documentElement;
        root.style.backgroundColor = dark ? '#0b1220' : '#f3f4f8';
        root.style.colorScheme = dark ? 'dark' : 'light';
        var mark = function () { if (document.body) document.body.dataset.theme = dark ? 'dark' : 'light'; };
        if (document.body) mark(); else document.addEventListener('DOMContentLoaded', mark);
    } catch (e) { }
})();
