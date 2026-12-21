// The lab terminal page: input, history, colours, challenges. Python runs in ./worker.js.
(function () {
  "use strict";
  var term = document.querySelector(".term");
  if (!term) return;
  var screen = term.querySelector(".term-out");
  var input = term.querySelector("textarea");
  var statusEl = document.querySelector(".term-status");
  var list = document.querySelector(".challenges");
  var progress = document.querySelector(".progress");
  var STORE_KEY = "cindertrace-lab-solved";
  var solved = {};
  try { solved = JSON.parse(localStorage.getItem(STORE_KEY) || "{}"); } catch (e) { solved = {}; }
  var challenges = [];
  var active = -1;
  var history = [];
  var hpos = 0;
  var busy = true;
  var worker = null;

  // ---- output, with the ANSI colours cindertrace prints turned into spans ----
  function esc(s) { return s.replace(/[&<>]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]; }); }
  var BASIC = ["#4b5d7a", "#ff6b81", "#5eead4", "#ffd166", "#2a86ff", "#b4b0ff", "#3fd2ff", "#d5e5fb"];
  var style = {};  // carried between writes: Python's output arrives a line at a time
  function ansi(text) {
    var out = "", open = false;
    var css0 = styleCss();
    if (css0) { out += '<span style="' + css0 + '">'; open = true; }
    var parts = text.split(/\x1b\[([0-9;]*)m/);
    for (var i = 0; i < parts.length; i++) {
      if (i % 2 === 0) { out += esc(parts[i]); continue; }
      var codes = parts[i] === "" ? [0] : parts[i].split(";").map(Number);
      for (var k = 0; k < codes.length; k++) {
        var c = codes[k];
        if (c === 0) style = {};
        else if (c === 1) style.b = true;
        else if (c === 2) style.d = true;
        else if (c === 3) style.i = true;
        else if (c === 4) style.u = true;
        else if (c === 22) { style.b = false; style.d = false; }
        else if (c >= 30 && c <= 37) style.fg = BASIC[c - 30];
        else if (c >= 90 && c <= 97) style.fg = BASIC[c - 90];
        else if (c === 39) style.fg = null;
        else if ((c === 38 || c === 48) && codes[k + 1] === 2) {
          var rgb = "rgb(" + codes[k + 2] + "," + codes[k + 3] + "," + codes[k + 4] + ")";
          if (c === 38) style.fg = rgb; else style.bg = rgb;
          k += 4;
        } else if ((c === 38 || c === 48) && codes[k + 1] === 5) {
          var col = BASIC[codes[k + 2] % 8];
          if (c === 38) style.fg = col; else style.bg = col;
          k += 2;
        } else if (c >= 40 && c <= 47) style.bg = BASIC[c - 40];
        else if (c === 49) style.bg = null;
      }
      if (open) { out += "</span>"; open = false; }
      var css = styleCss();
      if (css) { out += '<span style="' + css + '">'; open = true; }
    }
    if (open) out += "</span>";
    return out;
  }
  function styleCss() {
    var css = "";
    if (style.fg) css += "color:" + style.fg + ";";
    if (style.bg) css += "background:" + style.bg + ";";
    if (style.b) css += "font-weight:700;";
    if (style.d) css += "opacity:.6;";
    if (style.i) css += "font-style:italic;";
    if (style.u) css += "text-decoration:underline;";
    return css;
  }
  function write(text, cls) {
    if (cls) style = {};
    var span = document.createElement("span");
    if (cls) span.className = cls;
    span.innerHTML = ansi(text);
    screen.appendChild(span);
    screen.scrollTop = screen.scrollHeight;
  }
  function echo(code) {
    style = {};
    var lines = code.split("\n");
    write(lines.map(function (l, i) { return (i ? "  \u2026 " : "ct\u203a ") + l; }).join("\n") + "\n", "echo");
  }

  function setStatus(text, state) {
    statusEl.textContent = text;
    statusEl.setAttribute("data-state", state);
  }
  function setBusy(b) {
    busy = b;
    term.classList.toggle("busy", b);
    input.setAttribute("aria-busy", b ? "true" : "false");
  }

  // ---- the worker ----
  function start() {
    setBusy(true);
    setStatus("Starting...", "loading");
    try {
      worker = new Worker(new URL("assets/play/worker.js", document.baseURI), { type: "module" });
    } catch (e) {
      fail("This browser can't start the lab terminal (it needs module workers).");
      return;
    }
    worker.onerror = function () {
      fail("The Python runtime isn't part of this build of the site. Build it with " +
           "`python scripts/build_site.py --runtime` and serve the folder over http.");
    };
    worker.onmessage = function (e) {
      var m = e.data;
      if (m.type === "status") setStatus(m.text, "loading");
      else if (m.type === "ready") {
        challenges = m.challenges;
        renderChallenges();
        if (active < 0) active = firstOpen();
        renderChallenges();
        setStatus("Ready \u00b7 cindertrace " + m.version + " \u00b7 lab data", "ready");
        write("cindertrace " + m.version + " lab terminal. Fake Defender data with two planted attacks.\n" +
              "Type help() to begin, or pick a challenge. Enter runs, Shift+Enter adds a line.\n\n", "intro");
        setBusy(false);
        input.focus();
      } else if (m.type === "failed") fail("The lab terminal couldn't start: " + m.text);
      else if (m.type === "out") write(m.text);
      else if (m.type === "err") write(m.text, "err");
      else if (m.type === "done") {
        var fresh = (m.solved || []).filter(function (i) { return !solved[i]; });
        fresh.forEach(function (i) {
          solved[i] = true;
          write("\n\u2713 Challenge solved: " + challenges[i].title + "\n", "win");
        });
        if (fresh.length) {
          try { localStorage.setItem(STORE_KEY, JSON.stringify(solved)); } catch (e2) { /* private mode */ }
          if (solved[active] || active < 0) {
            var next = firstOpen();
            active = next;
            if (next >= 0) write("Next: " + challenges[next].title + ". " + challenges[next].task + "\n", "intro");
            else write("Every challenge traced. The trace is yours.\n", "win");
          }
          renderChallenges(fresh[0]);
        }
        write("\n");
        setBusy(false);
        input.focus();
      }
    };
  }
  function fail(text) {
    setStatus("Not available", "failed");
    write(text + "\n", "err");
    setBusy(true);
  }
  function restart() {
    if (worker) worker.terminate();
    screen.innerHTML = "";
    start();
  }

  function columns() {
    var probe = document.createElement("span");
    probe.textContent = "0000000000";
    probe.style.visibility = "hidden";
    screen.appendChild(probe);
    var w = probe.getBoundingClientRect().width / 10;
    screen.removeChild(probe);
    return Math.max(60, Math.floor((screen.clientWidth - 32) / (w || 8)));
  }

  function run(code) {
    if (busy || !code.trim()) return;
    history.push(code);
    hpos = history.length;
    echo(code);
    input.value = "";
    grow();
    if (code.trim() === "clear" || code.trim() === "clear()") { screen.innerHTML = ""; return; }
    setBusy(true);
    worker.postMessage({ type: "run", code: code, columns: columns() });
  }

  function grow() {
    input.style.height = "auto";
    input.style.height = Math.min(input.scrollHeight, 240) + "px";
  }

  input.addEventListener("input", grow);
  input.addEventListener("keydown", function (e) {
    var v = input.value;
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      run(v);
    } else if (e.key === "Tab") {
      e.preventDefault();
      var s = input.selectionStart;
      input.value = v.slice(0, s) + "    " + v.slice(input.selectionEnd);
      input.selectionStart = input.selectionEnd = s + 4;
    } else if (e.key === "ArrowUp" && v.lastIndexOf("\n", input.selectionStart - 1) < 0 && hpos > 0) {
      e.preventDefault();
      hpos -= 1; input.value = history[hpos]; grow();
    } else if (e.key === "ArrowDown" && v.indexOf("\n", input.selectionStart) < 0 && hpos < history.length) {
      e.preventDefault();
      hpos += 1; input.value = hpos < history.length ? history[hpos] : ""; grow();
    } else if (e.key === "l" && e.ctrlKey) {
      e.preventDefault(); screen.innerHTML = "";
    }
  });
  screen.addEventListener("click", function () { if (!window.getSelection().toString()) input.focus(); });

  document.querySelectorAll("[data-run]").forEach(function (b) {
    b.addEventListener("click", function () {
      input.value = b.getAttribute("data-run");
      grow();
      input.focus();
    });
  });
  var restartBtn = document.querySelector(".term-restart");
  if (restartBtn) restartBtn.addEventListener("click", restart);
  var clearBtn = document.querySelector(".term-clear");
  if (clearBtn) clearBtn.addEventListener("click", function () { screen.innerHTML = ""; input.focus(); });
  var resetBtn = document.querySelector(".challenge-reset");
  if (resetBtn) resetBtn.addEventListener("click", function () {
    solved = {};
    try { localStorage.removeItem(STORE_KEY); } catch (e) { /* private mode */ }
    active = 0;
    renderChallenges();
  });

  // ---- challenges ----
  function firstOpen() {
    for (var i = 0; i < challenges.length; i++) if (!solved[i]) return i;
    return -1;
  }
  function renderChallenges(flash) {
    var done = 0;
    list.innerHTML = "";
    challenges.forEach(function (c, i) {
      if (solved[i]) done += 1;
      var li = document.createElement("li");
      li.className = "challenge" + (solved[i] ? " solved" : "") + (i === active ? " active" : "") + (i === flash ? " flash" : "");
      li.innerHTML =
        '<button type="button" class="ch-head" aria-pressed="' + (i === active) + '">' +
        '<span class="ch-num">' + (solved[i] ? "\u2713" : String(i + 1).padStart(2, "0")) + "</span>" +
        '<span class="ch-title">' + esc(c.title) + "</span></button>" +
        '<p class="ch-task">' + esc(c.task) + "</p>" +
        '<details class="ch-hint"><summary>Hint</summary><p>' + esc(c.hint) + "</p></details>";
      li.querySelector(".ch-head").addEventListener("click", function () {
        active = i;
        renderChallenges();
        write("Challenge " + (i + 1) + ": " + c.title + ". " + c.task + "\n", "intro");
        input.focus();
      });
      list.appendChild(li);
    });
    progress.textContent = done + " of " + challenges.length + " traced";
    progress.style.setProperty("--p", challenges.length ? done / challenges.length : 0);
  }

  start();
})();
