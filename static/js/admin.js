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

  // Prompt for current administrator password when saving sensitive settings.
  document.addEventListener("DOMContentLoaded", function () {
    var form = document.querySelector("form.settings");
    var dialog = document.getElementById("step-up-dialog");
    if (!form || !dialog || typeof dialog.showModal !== "function") return;

    var pwInput = document.getElementById("step-up-password");
    var hiddenPw = form.querySelector("input[name='admin_current_password']");
    var fallback = form.querySelector("[data-step-up-fallback]");
    if (fallback) fallback.hidden = true;
    var summary = document.getElementById("step-up-summary");
    var confirmBtn = document.getElementById("step-up-confirm");
    var cancelBtn = document.getElementById("step-up-cancel");
    var fields = Array.prototype.slice.call(form.querySelectorAll("[data-step-up]"));

    function changedLabels() {
      var labels = [];
      fields.forEach(function (el) {
        var initial = (el.getAttribute("data-initial") || "").trim();
        var current = (el.value || "").trim();
        if (current !== initial) {
          labels.push(el.getAttribute("data-step-up"));
        }
      });
      return labels;
    }

    function openPrompt(labels) {
      if (summary) {
        var template = summary.getAttribute("data-template") || "Enter your password to change: {fields}.";
        summary.textContent = template.replace("{fields}", labels.join(", "));
      }
      pwInput.value = "";
      dialog.showModal();
      setTimeout(function () { pwInput.focus(); }, 0);
    }

    function submitWithPassword() {
      if (!pwInput.value) {
        pwInput.focus();
        return;
      }
      if (hiddenPw) hiddenPw.value = pwInput.value;
      pwInput.value = "";
      dialog.close();
      form.submit();
    }

    form.addEventListener("submit", function (event) {
      var button = event.submitter;
      if (button && button.hasAttribute("formaction")) return;
      var labels = changedLabels();
      if (labels.length > 0 && (!hiddenPw || !hiddenPw.value)) {
        event.preventDefault();
        openPrompt(labels);
      }
    });

    if (confirmBtn) confirmBtn.addEventListener("click", submitWithPassword);
    if (cancelBtn) {
      cancelBtn.addEventListener("click", function () {
        pwInput.value = "";
        if (hiddenPw) hiddenPw.value = "";
        dialog.close();
      });
    }
    pwInput.addEventListener("keydown", function (event) {
      if (event.key === "Enter") {
        event.preventDefault();
        submitWithPassword();
      }
    });
    dialog.addEventListener("cancel", function () {
      pwInput.value = "";
      if (hiddenPw) hiddenPw.value = "";
    });
  });
})();
