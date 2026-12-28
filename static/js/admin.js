// Small progressive enhancements for the admin pages. Everything works without it.
(function () {
  "use strict";

  // Ask before destructive actions: <form data-confirm> or <button data-confirm>.
  document.addEventListener("submit", function (event) {
    var form = event.target;
    var button = event.submitter;
    var message = (button && button.getAttribute("data-confirm")) ||
                  (!button || !button.hasAttribute("formaction") ? form.getAttribute("data-confirm") : null);
    if (message && !window.confirm(message)) {
      event.preventDefault();
    }
  }, true);

  // Copy buttons: <button data-copy="#selector" data-copied="Copied">.
  var copyTimers = new WeakMap();
  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-copy]");
    if (!button) return;
    var source = document.querySelector(button.getAttribute("data-copy"));
    if (!source) return;
    var text = source.textContent.trim();
    var originalLabel = button.dataset.copyLabel;
    if (!originalLabel) {
      originalLabel = button.textContent;
      button.dataset.copyLabel = originalLabel;
    }
    function done() {
      var previous = copyTimers.get(button);
      if (previous) clearTimeout(previous);
      button.textContent = button.getAttribute("data-copied") || originalLabel;
      button.classList.add("is-done");
      copyTimers.set(button, setTimeout(function () {
        button.textContent = originalLabel;
        button.classList.remove("is-done");
        copyTimers.delete(button);
      }, 2000));
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { fallback(source, done); });
    } else {
      fallback(source, done);
    }
  });

  function fallback(node, done) {
    select(node);
    try { if (document.execCommand("copy")) done(); } catch (e) { /* text stays selected */ }
  }

  function select(node) {
    var range = document.createRange();
    range.selectNodeContents(node);
    var sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }

  // Close an open "Manage" menu when clicking elsewhere.
  document.addEventListener("click", function (event) {
    document.querySelectorAll("details.menu[open]").forEach(function (menu) {
      if (!menu.contains(event.target)) menu.removeAttribute("open");
    });
  });
  // Enable/disable dependent fieldsets when their master checkbox changes.
  document.querySelectorAll("fieldset[data-depends-on]").forEach(function (fieldset) {
    var control = document.getElementById(fieldset.getAttribute("data-depends-on"));
    if (!control) return;
    var disabledTitle = fieldset.getAttribute("data-disabled-title");
    function sync() {
      fieldset.disabled = !control.checked;
      if (disabledTitle) {
        if (fieldset.disabled) fieldset.setAttribute("title", disabledTitle);
        else fieldset.removeAttribute("title");
      }
    }
    control.addEventListener("change", sync);
    sync();
  });
})();
