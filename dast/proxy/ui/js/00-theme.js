// ── Theme ──────────────────────────────────────────────────────────────────
// Loaded in <head>, before the stylesheet paints, so the page never flashes the
// wrong theme. The choice is 'system' (default), 'dark' or 'light'.
(function () {
  const KEY = 'dast-theme';
  const system = window.matchMedia('(prefers-color-scheme: light)');

  function choice() {
    try {
      const saved = localStorage.getItem(KEY);
      return saved === 'dark' || saved === 'light' ? saved : 'system';
    } catch (_) { return 'system'; }
  }

  function apply() {
    const picked = choice();
    const theme = picked === 'system' ? (system.matches ? 'light' : 'dark') : picked;
    document.documentElement.dataset.theme = theme;
    document.querySelectorAll('[data-theme-choice]').forEach(el => {
      el.setAttribute('aria-pressed', String(el.dataset.themeChoice === picked));
    });
  }

  window.setTheme = function (picked) {
    try {
      if (picked === 'dark' || picked === 'light') localStorage.setItem(KEY, picked);
      else localStorage.removeItem(KEY);
    } catch (_) { /* storage blocked: the choice lasts for this page only */ }
    apply();
  };
  window.syncThemeButtons = apply;
  system.addEventListener('change', apply);
  apply();
})();
