// Applies the saved theme before the page paints. Loaded as a file because the
// Content-Security-Policy does not allow inline scripts.
(function () {
  var saved = null;
  try { saved = localStorage.getItem('aic-sentinel-theme'); } catch (e) {}
  var light = saved === 'light' ||
    (saved !== 'dark' && window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches);
  document.documentElement.dataset.theme = light ? 'light' : 'dark';
})();
