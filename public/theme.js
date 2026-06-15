(function () {
  var THEME_KEY = 'musikquiz-theme';

  // Brand name per theme (used as prefix)
  var BRAND_PREFIX = {
    dark: 'OnlyMIP',
    ua:   'SLAVA MIP',
    tpb:  'The MIP Bay',
    ph:   'MIPHUB',
    spo:  'MIPify',
    yt:   'MIPTube'
  };

  // Suffix per page variant
  var BRAND_SUFFIX = {
    default: 'MusicQuiz',
    master:  'Quiz Master Panel'
  };

  function getSaved() {
    try { return localStorage.getItem(THEME_KEY) || 'dark'; } catch (e) { return 'dark'; }
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme === 'dark' ? '' : theme);

    // Swap logo src on all logo images
    var logos = { ua: '/logo-ua.svg', tpb: '/logo-tpb.svg', ph: '/logo-ph.svg', spo: '/logo-spo.svg', yt: '/logo-yt.svg' };
    var logoSrc = logos[theme] || '/logo.svg';
    document.querySelectorAll('.logo-img').forEach(function (img) {
      img.src = logoSrc;
    });

    // Update brand text on all .brand-text spans
    var prefix = BRAND_PREFIX[theme] || BRAND_PREFIX.dark;
    document.querySelectorAll('.brand-text').forEach(function (el) {
      var variant = el.getAttribute('data-brand-variant') || 'default';
      var suffix = BRAND_SUFFIX[variant] || BRAND_SUFFIX.default;
      el.textContent = prefix + ' ' + suffix;
    });

    // Sync dropdown value
    var sel = document.getElementById('theme-select');
    if (sel) sel.value = theme;
  }

  // Apply theme before first paint to prevent flash
  var saved = getSaved();
  if (saved !== 'dark') {
    document.documentElement.setAttribute('data-theme', saved);
  }

  document.addEventListener('DOMContentLoaded', function () {
    applyTheme(saved);

    var sel = document.getElementById('theme-select');
    if (sel) {
      sel.addEventListener('change', function () {
        var next = sel.value;
        try { localStorage.setItem(THEME_KEY, next); } catch (e) {}
        applyTheme(next);
      });
    }
  });
})();
