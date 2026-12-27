// Progressive enhancements for the public forms (signup, password reset).
// The server checks everything again; without this file the forms still work.
(function () {
  "use strict";

  var RULES = {
    length: function (v, min) { return Array.from(v).length >= min; },
    upper: function (v) { return /\p{Lu}/u.test(v); },
    digit: function (v) { return /\p{Nd}/u.test(v); },
    special: function (v) { return /[^\p{L}\p{N}\s]/u.test(v); }
  };

  // Live password rules: <ul data-rules-for="password" data-min="10" data-missing="Missing:">
  document.querySelectorAll("[data-rules-for]").forEach(function (list) {
    var input = document.getElementById(list.getAttribute("data-rules-for"));
    if (!input) return;
    var min = parseInt(list.getAttribute("data-min"), 10) || 10;
    var items = list.querySelectorAll("[data-rule]");
    list.classList.add("is-live");

    function check() {
      var value = input.value;
      var missing = [];
      items.forEach(function (item) {
        var rule = RULES[item.getAttribute("data-rule")];
        var ok = rule ? rule(value, min) : true;
        item.classList.toggle("is-ok", ok);
        if (!ok) missing.push(item.textContent.trim());
      });
      input.setCustomValidity(value && missing.length
        ? (list.getAttribute("data-missing") || "") + " " + missing.join(", ")
        : "");
      list.classList.toggle("is-touched", value.length > 0);
      var match = document.querySelector("[data-match-for='" + input.id + "']");
      if (match) match.dispatchEvent(new Event("input"));
    }
    input.addEventListener("input", check);
    check();
  });

  // Confirmation field: <input data-match-for="password" data-mismatch="...">
  document.querySelectorAll("[data-match-for]").forEach(function (confirm) {
    var input = document.getElementById(confirm.getAttribute("data-match-for"));
    var hint = document.getElementById(confirm.id + "-match");
    if (!input) return;
    confirm.addEventListener("input", function () {
      var filled = confirm.value.length > 0;
      var same = confirm.value === input.value;
      confirm.setCustomValidity(filled && !same ? (confirm.getAttribute("data-mismatch") || "") : "");
      if (hint) {
        hint.hidden = !filled;
        hint.classList.toggle("is-ok", same);
        hint.textContent = same ? hint.getAttribute("data-ok") : hint.getAttribute("data-bad");
      }
    });
  });

  // Show / hide password: <button data-toggle-password="password" data-show=".." data-hide="..">
  document.querySelectorAll("[data-toggle-password]").forEach(function (button) {
    var targets = button.getAttribute("data-toggle-password").split(" ")
      .map(function (id) { return document.getElementById(id); })
      .filter(Boolean);
    if (!targets.length) return;
    button.hidden = false;
    button.addEventListener("click", function () {
      var show = targets[0].type === "password";
      targets.forEach(function (t) { t.type = show ? "text" : "password"; });
      button.setAttribute("aria-pressed", show ? "true" : "false");
      button.setAttribute("aria-label", button.getAttribute(show ? "data-hide" : "data-show"));
      button.setAttribute("title", button.getAttribute(show ? "data-hide" : "data-show"));
    });
  });

  // Countdown before an action is allowed again:
  // <button data-countdown="60" data-wait="Resend in {t}" data-ready="Resend code">
  document.querySelectorAll("[data-countdown]").forEach(function (el) {
    var left = parseInt(el.getAttribute("data-countdown"), 10) || 0;
    if (left <= 0) return;
    var waitText = el.getAttribute("data-wait") || "{t}";
    var readyText = el.getAttribute("data-ready") || el.textContent;
    var done = false;
    function fmt(s) {
      var m = Math.floor(s / 60), r = s % 60;
      return m ? m + ":" + (r < 10 ? "0" : "") + r : s + " s";
    }
    function disable(on) {
      if (el.tagName === "A") {
        el.setAttribute("aria-disabled", on ? "true" : "false");
        el.classList.toggle("is-disabled", on);
      } else {
        el.disabled = on;
      }
    }
    function tick() {
      if (left <= 0) {
        done = true;
        el.textContent = readyText;
        disable(false);
        return;
      }
      el.textContent = waitText.replace("{t}", fmt(left));
      left -= 1;
      setTimeout(tick, 1000);
    }
    disable(true);
    el.addEventListener("click", function (e) { if (!done) e.preventDefault(); });
    tick();
  });
})();
