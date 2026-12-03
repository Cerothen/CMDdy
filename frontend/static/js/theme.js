// Applies the colour theme before the page paints, so it never flashes.
// The choice is saved per user on the server (My account) and cached in localStorage. data-theme holds the base scheme
// (light or dark) and data-palette the named theme, whose colours app.css defines.
(function () {
  'use strict';
  var KEY = 'cmddy_theme';
  // key: [name, base scheme]
  var THEMES = {
    system: ['System (Granite / Seafoam Day)', ''],
    harbour: ['Harbour Night', 'dark'],
    seafoam: ['Seafoam Day', 'light'],
    ember: ['Midnight Ember', 'dark'],
    canopy: ['Forest Canopy', 'dark'],
    frost: ['Arctic Frost', 'dark'],
    dusk: ['Lavender Dusk', 'dark'],
    terminal: ['Phosphor Terminal', 'dark'],
    paper: ['Sandstone Paper', 'light'],
    amoled: ['AMOLED Black', 'dark'],
    obsidian: ['Obsidian', 'dark'],
    granite: ['Granite', 'dark'],
    crimson: ['Crimson Night', 'dark'],
    abyss: ['Deep Ocean', 'dark'],
    mocha: ['Mocha', 'dark'],
    blossom: ['Cherry Blossom', 'light'],
    glacier: ['Glacier Day', 'light'],
  };
  // Granite is the default theme and the dark half of System.
  var DEFAULT = 'granite';
  var CHOICES = Object.keys(THEMES);
  var LEGACY = { dark: 'harbour', light: 'seafoam' };
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;

  function get() {
    var v = DEFAULT;
    try { v = window.localStorage.getItem(KEY) || DEFAULT; } catch (e) { /* storage blocked */ }
    v = LEGACY[v] || v;
    return THEMES[v] ? v : DEFAULT;
  }
  // resolve returns the named theme actually shown ("system" follows the OS).
  function resolve(choice) {
    choice = LEGACY[choice] || choice;
    if (THEMES[choice] && choice !== 'system') return choice;
    return media && media.matches ? 'seafoam' : 'granite';
  }
  function base(choice) { return THEMES[resolve(choice)][1]; }
  function apply() {
    var t = resolve(get());
    document.documentElement.setAttribute('data-theme', THEMES[t][1]);
    document.documentElement.setAttribute('data-palette', t);
    return t;
  }
  function set(choice) {
    choice = LEGACY[choice] || choice;
    if (!THEMES[choice]) choice = DEFAULT;
    try { window.localStorage.setItem(KEY, choice); } catch (e) { /* storage blocked */ }
    apply();
    try { document.dispatchEvent(new CustomEvent('cmddy-theme', { detail: { choice: choice } })); } catch (e) { /* old browser */ }
  }
  function next() {
    var i = CHOICES.indexOf(get());
    set(CHOICES[(i + 1) % CHOICES.length]);
    return get();
  }
  function list() {
    return CHOICES.map(function (k) { return { key: k, name: THEMES[k][0], base: THEMES[k][1] }; });
  }
  if (media) {
    var onChange = function () { if (get() === 'system') set('system'); };
    if (media.addEventListener) media.addEventListener('change', onChange);
    else if (media.addListener) media.addListener(onChange);
  }
  apply();
  window.CMDdyTheme = { get: get, set: set, next: next, resolve: resolve, base: base, list: list, choices: CHOICES.slice(), defaultTheme: DEFAULT };
})();
