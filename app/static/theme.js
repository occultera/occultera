// SPDX-License-Identifier: AGPL-3.0-only
// Light / dark / system theme, applied before the first paint; the choice stays in this browser only.
(function () {
  var KEY = "occ-theme", root = document.documentElement;
  function get() { try { return localStorage.getItem(KEY) || "auto"; } catch (e) { return "auto"; } }
  function apply(m) { if (m === "light" || m === "dark") root.setAttribute("data-theme", m); else root.removeAttribute("data-theme"); }
  apply(get());
  document.addEventListener("DOMContentLoaded", function () {
    function mark() { var m = get(); document.querySelectorAll("[data-theme-set]").forEach(function (b) {
      b.classList.toggle("on", b.getAttribute("data-theme-set") === m); }); }
    document.querySelectorAll("[data-theme-set]").forEach(function (b) {
      b.addEventListener("click", function () {
        var m = b.getAttribute("data-theme-set");
        try { localStorage.setItem(KEY, m); } catch (e) { /* private mode: this page only */ }
        apply(m); mark();
        var d = b.closest("details"); if (d) d.removeAttribute("open");
      });
    });
    mark();
  });
})();
