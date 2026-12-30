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
        var value = el.type === "checkbox" ? (el.checked ? "1" : "") : el.value;
        var current = (value || "").trim();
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

  // Remove a role/link row (persisted on Save).
  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-remove-role]");
    if (!button) return;
    var row = button.closest(".role-row");
    if (row) row.remove();
  });

  // Add a new link row above the template row (persisted on Save).
  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-add-role]");
    if (!button) return;
    var newRow = button.closest(".role-row--new");
    var container = newRow && newRow.parentElement;
    if (!newRow || !container) return;

    var inputs = newRow.querySelectorAll("input");
    var row = document.createElement("div");
    row.className = "role-row";

    inputs.forEach(function (src) {
      var input = document.createElement("input");
      input.className = src.className;
      input.type = src.type;
      input.name = src.name;
      input.maxLength = src.maxLength;
      input.placeholder = src.placeholder;
      input.value = src.value;
      src.value = "";
      row.appendChild(input);
    });

    var remove = document.createElement("button");
    remove.type = "button";
    remove.className = "btn btn--danger btn--small role-remove";
    remove.setAttribute("data-remove-role", "");
    var removeLabel = button.getAttribute("data-remove-label") || "Remove link";
    remove.setAttribute("aria-label", removeLabel);
    remove.setAttribute("title", removeLabel);
    remove.textContent = "×";
    row.appendChild(remove);

    var empty = container.querySelector(".empty--inline");
    if (empty) empty.remove();
    container.insertBefore(row, newRow);
    var first = newRow.querySelector("input");
    if (first) first.focus();
  });

  // Searchable group picker with removable selected chips and floating dropdown.
  document.querySelectorAll("[data-group-picker]").forEach(function (picker) {
    var chips = picker.querySelector("[data-picker-chips]");
    var search = picker.querySelector("[data-picker-search]");
    var list = picker.querySelector("[data-picker-list]");
    var items = Array.prototype.slice.call(picker.querySelectorAll("[data-picker-item]"));
    var singleSelect = picker.hasAttribute("data-single-select");
    if (!chips || !search || !list || !items.length) return;

    function renderChips() {
      chips.textContent = "";
      items.forEach(function (item) {
        var box = item.querySelector("input[type=checkbox]");
        if (!box || !box.checked) return;
        var chip = document.createElement("span");
        chip.className = "picker-chip";
        chip.appendChild(document.createTextNode(item.getAttribute("data-label") || box.value));
        var btn = document.createElement("button");
        btn.type = "button";
        btn.setAttribute("aria-label",
          (picker.getAttribute("data-remove-label") || "Remove {name}")
            .replace("{name}", function () { return item.getAttribute("data-label") || ""; }));
        btn.textContent = "×";
        btn.addEventListener("click", function () {
          box.checked = false;
          renderChips();
          applyFilter();
        });
        chip.appendChild(btn);
        chips.appendChild(chip);
      });
    }

    function applyFilter() {
      var q = search.value.trim().toLowerCase();
      var visible = 0;
      items.forEach(function (item) {
        var box = item.querySelector("input[type=checkbox]");
        var label = (item.getAttribute("data-label") || "").toLowerCase();
        var hide = (box && box.checked) || (q !== "" && label.indexOf(q) === -1);
        item.hidden = hide;
        if (!hide) visible++;
      });
      if (document.activeElement === search || q !== "") {
        list.hidden = visible === 0;
      } else {
        list.hidden = true;
      }
    }

    list.hidden = true;
    search.addEventListener("focus", applyFilter);
    search.addEventListener("input", applyFilter);
    picker.addEventListener("change", function (event) {
      if (singleSelect && event.target && event.target.type === "checkbox" && event.target.checked) {
        items.forEach(function (item) {
          var box = item.querySelector("input[type=checkbox]");
          if (box && box !== event.target) box.checked = false;
        });
      }
      search.value = "";
      renderChips();
      applyFilter();
      list.hidden = true;
    });
    document.addEventListener("click", function (event) {
      if (!picker.contains(event.target)) list.hidden = true;
    });
    renderChips();
  });

  // Scroll to and focus password field(s) that must be re-typed after endpoint change.
  document.addEventListener("DOMContentLoaded", function () {
    var flashed = document.querySelector(".input--flash");
    if (!flashed) return;
    setTimeout(function () {
      try { flashed.scrollIntoView({ block: "center", behavior: "smooth" }); } catch (e) {}
      try { flashed.focus({ preventScroll: true }); } catch (e) {}
    }, 50);
  });

  // Sync stub group checkboxes with real LLDAP group checkboxes on account detail.
  document.querySelectorAll("[data-stub-group-sync]").forEach(function (form) {
    var stubBoxes = Array.prototype.slice.call(form.querySelectorAll('input[name="stub_ids"]'));
    var groupBoxes = Array.prototype.slice.call(form.querySelectorAll('input[data-real-group-id]'));
    if (!stubBoxes.length || !groupBoxes.length) return;

    function parseGroups(box) {
      return (box.getAttribute("data-stub-groups") || "").split(",").filter(Boolean);
    }

    function grantedMap() {
      var map = {};
      stubBoxes.forEach(function (sb) {
        if (!sb.checked) return;
        var name = sb.getAttribute("data-stub-name") || sb.value;
        parseGroups(sb).forEach(function (gid) {
          if (!map[gid]) map[gid] = [];
          map[gid].push(name);
        });
      });
      return map;
    }

    function sync(removedGroups) {
      var granted = grantedMap();
      groupBoxes.forEach(function (gb) {
        var gid = gb.getAttribute("data-real-group-id");
        var names = granted[gid] || [];
        var label = gb.closest("label");
        var badge = label ? label.querySelector("[data-stub-via]") : null;
        if (names.length) {
          gb.checked = true;
          gb.disabled = true;
          if (badge) {
            badge.textContent = "via " + names.join(", ");
            badge.hidden = false;
          }
        } else {
          gb.disabled = false;
          if (removedGroups && removedGroups[gid]) {
            gb.checked = false;
          }
          if (badge) {
            badge.textContent = "";
            badge.hidden = true;
          }
        }
      });
    }

    stubBoxes.forEach(function (sb) {
      sb.addEventListener("change", function () {
        var removed = null;
        if (!sb.checked) {
          removed = {};
          parseGroups(sb).forEach(function (gid) { removed[gid] = true; });
        }
        sync(removed);
      });
    });
    sync(null);
  });
})();
