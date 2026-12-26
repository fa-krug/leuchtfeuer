// Leuchtfeuer web UI: copy, share, download, confirmations, local times and "select all". Pages work without it;
// it only adds conveniences.
"use strict";
(function () {
  function textOf(id) {
    var el = document.getElementById(id);
    return el ? el.textContent : "";
  }
  function flash(button, text) {
    var old = button.textContent;
    button.textContent = text;
    button.disabled = true;
    setTimeout(function () { button.textContent = old; button.disabled = false; }, 1500);
  }
  function copy(button, text) {
    if (!navigator.clipboard) { flash(button, "Copy failed"); return; }
    navigator.clipboard.writeText(text).then(
      function () { flash(button, "Copied"); },
      function () { flash(button, "Copy failed"); }
    );
  }
  // Copy text that is still on its way (a promise): Safari keeps the click's user activation only for a clipboard
  // write started in the click, so hand ClipboardItem the promise where it exists.
  function copyLater(button, promise) {
    function failed() {
      promise.then(function () { flash(button, "Copy failed"); }, function () { flash(button, "Token failed"); });
    }
    if (navigator.clipboard && navigator.clipboard.write && window.ClipboardItem) {
      var blob = promise.then(function (text) { return new Blob([text], { type: "text/plain" }); });
      blob.catch(function () {});
      var item;
      try {
        item = new window.ClipboardItem({ "text/plain": blob });
      } catch (err) {
        item = null;
      }
      if (item) {
        navigator.clipboard.write([item]).then(function () { flash(button, "Copied"); }, failed);
        return;
      }
    }
    promise.then(function (text) { copy(button, text); }, function () { flash(button, "Token failed"); });
  }
  function share(button, text, again) {
    navigator.share({ title: document.title, text: text }).catch(function (err) {
      if (err && err.name === "AbortError") { return; }
      // The token took too long: the click's user activation is gone. The text has the token now; the next press
      // shares it without asking for another.
      if (again && err && err.name === "NotAllowedError") { flash(button, "Press Share again"); return; }
      copy(button, text);
    });
  }
  function download(button, text) {
    var blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    var link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = button.dataset.filename || "download.txt";
    document.body.appendChild(link);
    link.click();
    setTimeout(function () { URL.revokeObjectURL(link.href); link.remove(); }, 0);
  }

  // The release step of a problem's prompt (problem page): while its box is ticked, the prompt shows the step with a
  // placeholder; Copy, Share or Download first asks the server for a one-time token and puts it in place of the
  // placeholder (once: later presses reuse it). Unticked, the plain prompt.
  var release = null;
  (function () {
    var box = document.querySelector("input[data-release-for]");
    var pre = box && document.getElementById(box.dataset.releaseFor);
    var plain = box && document.getElementById(box.dataset.releasePlain);
    if (!box || !pre || !plain || !box.dataset.placeholder) { return; }
    release = { box: box, pre: pre, plain: plain.content.textContent, text: pre.textContent, pending: null };
    var wrap = box.closest("[hidden]");
    if (wrap) { wrap.hidden = false; }
    function show() { pre.textContent = box.checked ? release.text : release.plain; }
    box.addEventListener("change", show);
    show();
  })();
  function needsToken(id) {
    return release !== null && id === release.pre.id && release.box.checked &&
      release.text.indexOf(release.box.dataset.placeholder) !== -1;
  }
  function withToken() {
    if (release.pending) { return release.pending; }
    var box = release.box;
    release.pending = fetch(box.dataset.releaseUrl, {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRF-Token": box.dataset.csrf || "", "Accept": "application/json" }
    }).then(function (response) {
      if (!response.ok) { throw new Error("no token"); }
      return response.json();
    }).then(function (data) {
      if (!data || typeof data.token !== "string" || data.token.indexOf("lfo_") !== 0) { throw new Error("no token"); }
      release.text = release.text.split(box.dataset.placeholder).join(data.token);
      if (box.checked) { release.pre.textContent = release.text; }
      return release.text;
    });
    release.pending.catch(function () { release.pending = null; });
    return release.pending;
  }

  document.addEventListener("click", function (event) {
    var button = event.target.closest("button[data-copy], button[data-share], button[data-download]");
    if (!button) { return; }
    var id = button.dataset.copy || button.dataset.share || button.dataset.download;
    if (needsToken(id)) {
      if (button.dataset.copy) {
        copyLater(button, withToken());
      } else if (button.dataset.share && navigator.share) {
        withToken().then(function (text) { share(button, text, true); }, function () { flash(button, "Token failed"); });
      } else if (button.dataset.share) {
        copyLater(button, withToken());
      } else {
        withToken().then(function (text) { download(button, text); }, function () { flash(button, "Token failed"); });
      }
      return;
    }
    if (button.dataset.copy) {
      copy(button, textOf(button.dataset.copy));
    } else if (button.dataset.share) {
      var text = textOf(button.dataset.share);
      if (navigator.share) {
        share(button, text, false);
      } else {
        copy(button, text);
      }
    } else if (button.dataset.download) {
      download(button, textOf(button.dataset.download));
    }
  });
  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (form.dataset && form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
      event.preventDefault();
    }
  });
  // Times: the server writes UTC ("2026-12-14 09:30 UTC" in <time datetime>); show them in the browser's time zone,
  // recent ones relative ("5 min ago", "yesterday 14:02"). The title keeps the absolute UTC time.
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  function clock(d) { return pad(d.getHours()) + ":" + pad(d.getMinutes()); }
  function day(d) { return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()); }
  function startOfDay(d) { return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime(); }
  function relative(d, now) {
    var seconds = Math.round((now - d) / 1000);
    if (seconds >= -60 && seconds < 60) { return "just now"; }
    if (seconds > 0 && seconds < 3600) { return Math.floor(seconds / 60) + " min ago"; }
    var days = Math.round((startOfDay(now) - startOfDay(d)) / 86400000);
    if (days === 0) {
      if (seconds > 0 && seconds < 6 * 3600) { return Math.floor(seconds / 3600) + " h ago"; }
      return "today " + clock(d);
    }
    if (days === 1) { return "yesterday " + clock(d); }
    if (days === -1) { return "tomorrow " + clock(d); }
    return day(d) + " " + clock(d);
  }
  function localizeTimes() {
    var now = new Date();
    document.querySelectorAll("time[datetime]").forEach(function (el) {
      var raw = el.getAttribute("datetime");
      if (!raw || raw.length <= 10) { return; } // a date without a time stays as it is
      if (!/(Z|[+-]\d\d:?\d\d)$/.test(raw)) { raw += "Z"; }
      var d = new Date(raw);
      if (isNaN(d.getTime())) { return; }
      if (!el.dataset.utc) { el.dataset.utc = el.textContent; }
      el.title = el.dataset.utc;
      el.textContent = relative(d, now);
    });
  }
  localizeTimes();
  setInterval(localizeTimes, 60000);

  // "Select all" boxes (shown only with this script) tick every checkbox of their name.
  document.querySelectorAll("input[data-select-all]").forEach(function (box) {
    var label = box.closest("[hidden]");
    if (label) { label.hidden = false; }
    var name = box.dataset.selectAll;
    function boxes() { return document.querySelectorAll('input[type="checkbox"][name="' + name + '"]'); }
    box.addEventListener("change", function () {
      boxes().forEach(function (b) { b.checked = box.checked; });
    });
    document.addEventListener("change", function (event) {
      if (event.target.name !== name) { return; }
      var all = boxes(), ticked = 0;
      all.forEach(function (b) { if (b.checked) { ticked += 1; } });
      box.checked = ticked > 0 && ticked === all.length;
      box.indeterminate = ticked > 0 && ticked < all.length;
    });
  });

  // Close the account menu when clicking elsewhere or pressing Escape.
  document.addEventListener("click", function (event) {
    document.querySelectorAll("details.menu[open]").forEach(function (menu) {
      if (!menu.contains(event.target)) { menu.removeAttribute("open"); }
    });
  });
  document.addEventListener("keydown", function (event) {
    if (event.key !== "Escape") { return; }
    document.querySelectorAll("details.menu[open]").forEach(function (menu) {
      menu.removeAttribute("open");
      menu.querySelector("summary").focus();
    });
  });
})();
