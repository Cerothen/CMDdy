// Applies the colour theme before the page paints, so it never flashes dark.
// The choice (system, light or dark) is kept per browser in localStorage.
(function () {
  'use strict';
  var KEY = 'cmddy_theme';
  var CHOICES = ['system', 'light', 'dark'];
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;

  function get() {
    var v = 'system';
    try { v = window.localStorage.getItem(KEY) || 'system'; } catch (e) { /* storage blocked */ }
    return CHOICES.indexOf(v) >= 0 ? v : 'system';
  }
  function resolve(choice) {
    if (choice === 'light' || choice === 'dark') return choice;
    return media && media.matches ? 'light' : 'dark';
  }
  function apply() {
    var t = resolve(get());
    document.documentElement.setAttribute('data-theme', t);
    return t;
  }
  function set(choice) {
    if (CHOICES.indexOf(choice) < 0) choice = 'system';
    try { window.localStorage.setItem(KEY, choice); } catch (e) { /* storage blocked */ }
    apply();
    try { document.dispatchEvent(new CustomEvent('cmddy-theme', { detail: { choice: choice } })); } catch (e) { /* old browser */ }
  }
  function next() {
    var i = CHOICES.indexOf(get());
    set(CHOICES[(i + 1) % CHOICES.length]);
    return get();
  }
  if (media) {
    var onChange = function () { if (get() === 'system') set('system'); };
    if (media.addEventListener) media.addEventListener('change', onChange);
    else if (media.addListener) media.addListener(onChange);
  }
  apply();
  window.CMDdyTheme = { get: get, set: set, next: next, resolve: resolve, choices: CHOICES.slice() };
})();
