// atlas UI glue. No inline scripts anywhere (strict CSP); everything starts here.
// Topology lives in topology.js (loaded only on that page).
(function () {
  "use strict";

  // ------------------------------------------------------------ theme toggle
  function storedTheme() {
    try { return localStorage.getItem("atlas-theme"); } catch (e) { return null; }
  }
  function applyTheme(t) {
    if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  }
  applyTheme(storedTheme());

  // ------------------------------------------------------------ list filtering
  // <div class="seg" data-filter-target="#grid"><button data-filter="pve-vm">…  → items' data-kind
  function wireSegFilters(root) {
    root.querySelectorAll(".seg[data-filter-target]").forEach(function (seg) {
      var target = document.querySelector(seg.dataset.filterTarget);
      if (!target) return;
      seg.querySelectorAll("[data-filter]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          var kinds = btn.dataset.filter.split(" ");
          seg.querySelectorAll("[data-filter]").forEach(function (b) { b.classList.toggle("on", b === btn); });
          target.querySelectorAll("[data-kind]").forEach(function (item) {
            item.classList.toggle("is-hidden", kinds[0] !== "all" && kinds.indexOf(item.dataset.kind) < 0);
          });
        });
      });
    });
  }

  // <input data-search-target="#table-or-grid">  → hides children whose data-search lacks the text
  function wireSearch(root) {
    root.querySelectorAll("input[data-search-target]").forEach(function (input) {
      input.addEventListener("input", function () {
        var q = input.value.trim().toLowerCase();
        document.querySelectorAll(input.dataset.searchTarget).forEach(function (target) {
          target.querySelectorAll("[data-search]").forEach(function (item) {
            item.classList.toggle("no-match", q !== "" && item.dataset.search.toLowerCase().indexOf(q) < 0);
          });
        });
      });
    });
  }

  // <div data-tabset><button class="tab-btn" data-tab="id">…<div class="tab-panel" id="id">
  function wireTabs(root) {
    root.querySelectorAll("[data-tabset]").forEach(function (set) {
      set.querySelectorAll(".tab-btn").forEach(function (btn) {
        btn.addEventListener("click", function () {
          set.querySelectorAll(".tab-btn").forEach(function (b) { b.classList.toggle("on", b === btn); });
          set.querySelectorAll(".tab-panel").forEach(function (p) { p.classList.toggle("on", p.id === btn.dataset.tab); });
          var search = set.querySelector("input[data-search-target]");
          if (search) search.dispatchEvent(new Event("input"));
        });
      });
    });
  }

  // ------------------------------------------------------------ toast + copy buttons
  function toast(msg) {
    var t = document.createElement("div");
    t.className = "toast";
    t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(function () { t.classList.add("out"); }, 2400);
    setTimeout(function () { t.remove(); }, 3000);
  }
  window.atlasToast = toast;
  // <button data-copy="text" data-copy-what="SSH command">
  function wireCopy(root) {
    root.querySelectorAll("[data-copy]").forEach(function (b) {
      b.addEventListener("click", function () {
        if (!navigator.clipboard) { toast(b.dataset.copy); return; }
        navigator.clipboard.writeText(b.dataset.copy).then(function () {
          toast((b.dataset.copyWhat || "Text") + " copied");
        });
      });
    });
  }

  // ------------------------------------------------------------ dropdown menus (<details>)
  function wireDropdowns() {
    var menus = Array.prototype.slice.call(document.querySelectorAll("details.dropdown"));
    menus.forEach(function (d) {
      d.addEventListener("toggle", function () {
        if (d.open) menus.forEach(function (o) { if (o !== d) o.open = false; });
      });
    });
    document.addEventListener("click", function (e) {
      menus.forEach(function (d) { if (d.open && !d.contains(e.target)) d.open = false; });
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") menus.forEach(function (d) { if (d.open) { d.open = false; d.querySelector("summary").focus(); } });
    });
  }

  // ------------------------------------------------------------ Proxmox board filter (ADR-045)
  function wireBoard(root) {
    var q = root.querySelector("#pb-search"), stopped = root.querySelector("#pb-stopped");
    if (!q || !stopped) return;
    var count = root.querySelector("#pb-count");
    function apply() {
      var needle = q.value.trim().toLowerCase(), shown = 0, all = 0;
      root.querySelectorAll(".pb-guest").forEach(function (g) {
        all += 1;
        var ok = (!needle || (g.dataset.search || "").indexOf(needle) >= 0) &&
          (stopped.checked || g.dataset.status !== "stopped");
        g.hidden = !ok;
        if (ok) shown += 1;
      });
      if (count) count.textContent = shown === all ? all + " machines" : shown + " of " + all;
    }
    q.addEventListener("input", apply);
    stopped.addEventListener("change", apply);
    apply();
  }

  // ------------------------------------------------------------ progress bars (CSP: no style attrs)
  function wireBars(root) {
    root.querySelectorAll("[data-pct]").forEach(function (b) {
      var v = Math.max(0, Math.min(100, parseFloat(b.dataset.pct) || 0));
      b.style.width = v + "%";
      b.classList.toggle("hot", v >= 85);
    });
  }

  // ------------------------------------------------------------ radio pills (Services state)
  function wireRadioPills(root) {
    root.querySelectorAll(".seg-radio").forEach(function (set) {
      set.addEventListener("change", function () {
        set.querySelectorAll("label").forEach(function (l) { l.classList.toggle("on", l.querySelector("input").checked); });
      });
    });
  }

  // ------------------------------------------------------------ quick find (Ctrl+K)
  var paletteItems = null;
  function openPalette() {
    var dlg = document.getElementById("palette");
    if (!dlg || typeof dlg.showModal !== "function") return;
    var input = document.getElementById("palette-q");
    dlg.showModal();
    input.value = "";
    input.focus();
    if (paletteItems) { renderPalette(""); return; }
    fetch("/api/palette", { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) { return r.ok ? r.json() : { items: [] }; })
      .then(function (d) { paletteItems = d.items || []; renderPalette(input.value); })
      .catch(function () { paletteItems = []; });
  }
  function score(item, q) {
    var l = item.label.toLowerCase(), h = (item.hint || "").toLowerCase();
    if (!q) return item.hint === "page" ? 1 : 0;
    if (l === q) return 100;
    if (l.indexOf(q) === 0) return 60;
    if (l.indexOf(q) > 0) return 30;
    if (h.indexOf(q) >= 0) return 10;
    // letters in order ("dkr01" -> docker01)
    var i = 0;
    for (var c = 0; c < l.length && i < q.length; c++) if (l[c] === q[i]) i++;
    return i === q.length ? 5 : 0;
  }
  function renderPalette(q) {
    var list = document.getElementById("palette-list");
    if (!list || !paletteItems) return;
    q = q.trim().toLowerCase();
    var hits = paletteItems.map(function (it) { return { it: it, s: score(it, q) }; })
      .filter(function (x) { return x.s > 0; })
      .sort(function (a, b) { return b.s - a.s || a.it.label.localeCompare(b.it.label); })
      .slice(0, 12);
    list.textContent = "";
    hits.forEach(function (x, i) {
      var li = document.createElement("li");
      li.setAttribute("role", "option");
      if (i === 0) li.classList.add("on");
      var a = document.createElement("a");
      a.href = x.it.href;
      a.appendChild(document.createTextNode(x.it.label));
      var hint = document.createElement("span");
      hint.className = "muted small";
      hint.textContent = x.it.hint || "";
      a.appendChild(hint);
      li.appendChild(a);
      list.appendChild(li);
    });
    if (!hits.length) {
      var none = document.createElement("li");
      none.className = "muted";
      none.textContent = "Nothing found";
      list.appendChild(none);
    }
  }
  function movePalette(step) {
    var items = Array.prototype.slice.call(document.querySelectorAll("#palette-list li[role=option]"));
    if (!items.length) return;
    var i = items.findIndex(function (li) { return li.classList.contains("on"); });
    items.forEach(function (li) { li.classList.remove("on"); });
    var next = items[(i + step + items.length) % items.length];
    next.classList.add("on");
    next.scrollIntoView({ block: "nearest" });
  }
  function wirePalette() {
    var btn = document.getElementById("palette-open");
    var input = document.getElementById("palette-q");
    var dlg = document.getElementById("palette");
    if (!dlg || !input) return;
    document.querySelectorAll(".js-palette").forEach(function (b) { b.addEventListener("click", function () { closeSide(); openPalette(); }); });
    if (btn && !btn.classList.contains("js-palette")) btn.addEventListener("click", openPalette);
    document.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && (e.key === "k" || e.key === "K")) { e.preventDefault(); openPalette(); }
    });
    input.addEventListener("input", function () { renderPalette(input.value); });
    input.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") { e.preventDefault(); movePalette(1); }
      if (e.key === "ArrowUp") { e.preventDefault(); movePalette(-1); }
      if (e.key === "Enter") {
        var on = document.querySelector("#palette-list li.on a");
        if (on) window.location.href = on.getAttribute("href");
      }
    });
    dlg.addEventListener("click", function (e) { if (e.target === dlg) dlg.close(); });
  }

  // ------------------------------------------------------------ sidebar drawer (phones, tablets)
  function closeSide() {
    document.body.classList.remove("side-open");
    var scrim = document.getElementById("scrim"), open = document.getElementById("side-open");
    if (scrim) scrim.hidden = true;
    if (open) open.setAttribute("aria-expanded", "false");
  }
  function wireSide() {
    var open = document.getElementById("side-open"), close = document.getElementById("side-close");
    var scrim = document.getElementById("scrim");
    if (!open) return;
    open.addEventListener("click", function () {
      document.body.classList.add("side-open");
      if (scrim) scrim.hidden = false;
      open.setAttribute("aria-expanded", "true");
      var here = document.querySelector(".side-nav [aria-current]") || document.querySelector(".side-nav a");
      if (here) here.focus();
    });
    if (close) close.addEventListener("click", closeSide);
    if (scrim) scrim.addEventListener("click", closeSide);
    document.addEventListener("keydown", function (e) { if (e.key === "Escape") closeSide(); });
  }

  // ------------------------------------------------------------ wide tables scroll inside their card
  function wrapTables(root) {
    root.querySelectorAll("table").forEach(function (t) {
      var p = t.parentElement;
      if (!p || p.classList.contains("table-scroll") || p.classList.contains("tscroll") || p.closest(".tab-panel")) return;
      var w = document.createElement("div");
      w.className = "tscroll";
      p.insertBefore(w, t);
      w.appendChild(t);
    });
  }

  // ------------------------------------------------------------ facet filters + sortable tables
  // <div data-facets="#table"><button data-facet="state" data-value="healthy">  → rows' data-state
  function wireFacets(root) {
    root.querySelectorAll("[data-facets]").forEach(function (box) {
      var table = document.querySelector(box.dataset.facets);
      if (!table) return;
      var active = {};
      function apply() {
        table.querySelectorAll("tbody tr").forEach(function (tr) {
          var ok = Object.keys(active).every(function (k) { return !active[k] || tr.dataset[k] === active[k]; });
          tr.classList.toggle("is-hidden", !ok);
        });
      }
      box.querySelectorAll("[data-facet]").forEach(function (btn) {
        btn.setAttribute("aria-pressed", btn.classList.contains("on") ? "true" : "false");
        btn.addEventListener("click", function () {
          var f = btn.dataset.facet;
          active[f] = btn.dataset.value;
          box.querySelectorAll("[data-facet='" + f + "']").forEach(function (b) {
            b.classList.toggle("on", b === btn);
            b.setAttribute("aria-pressed", b === btn ? "true" : "false");
          });
          apply();
        });
      });
    });
  }
  function wireSort(root) {
    root.querySelectorAll("table.sortable").forEach(function (table) {
      table.querySelectorAll("th[data-sort]").forEach(function (th, col) {
        th.tabIndex = 0;
        th.setAttribute("role", "button");
        function sort() {
          var asc = th.getAttribute("aria-sort") !== "ascending";
          table.querySelectorAll("th[data-sort]").forEach(function (o) { o.removeAttribute("aria-sort"); });
          th.setAttribute("aria-sort", asc ? "ascending" : "descending");
          var body = table.tBodies[0];
          var rows = Array.prototype.slice.call(body.rows);
          var idx = Array.prototype.indexOf.call(th.parentNode.children, th);
          function key(r) {
            var c = r.cells[idx];
            if (!c) return "";
            var v = c.dataset.sortValue;
            return v !== undefined ? parseFloat(v) : c.textContent.trim().toLowerCase();
          }
          rows.sort(function (a, b) {
            var x = key(a), y = key(b);
            var r = (typeof x === "number" && typeof y === "number") ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
            return asc ? r : -r;
          });
          rows.forEach(function (r) { body.appendChild(r); });
        }
        th.addEventListener("click", sort);
        th.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); sort(); } });
      });
    });
  }


  // ------------------------------------------------------------ portal (ADR-049)
  // Search, category filter, clock and keyboard shortcuts. The page works without this:
  // every shortcut is a plain link and every category is visible.
  function wirePortal() {
    var root = document.querySelector("[data-portal]");
    if (!root) return;
    var time = document.getElementById("p-time"), date = document.getElementById("p-date"), hi = document.getElementById("nt-hi");
    function tick() {
      var now = new Date();
      if (time) { time.textContent = now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }); time.dateTime = now.toISOString(); }
      if (date) date.textContent = now.toLocaleDateString([], { weekday: "long", day: "numeric", month: "long" });
      var h = now.getHours();
      if (hi) hi.textContent = h < 5 ? "Good night" : h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
    }
    tick();
    setInterval(tick, 15000);

    var q = document.getElementById("p-q");
    var chips = Array.prototype.slice.call(root.querySelectorAll(".p-chip"));
    var groups = Array.prototype.slice.call(root.querySelectorAll("[data-group]"));
    var empty = document.getElementById("p-empty"), emptyQ = document.getElementById("p-empty-q");
    var show = "all";
    try { show = sessionStorage.getItem("atlas-portal-show") || "all"; } catch (e) { /* storage off */ }
    if (!chips.some(function (c) { return c.dataset.show === show; })) show = "all";

    function apply() {
      var text = q ? q.value.trim().toLowerCase() : "";
      var any = false;
      chips.forEach(function (c) { c.setAttribute("aria-pressed", c.dataset.show === show ? "true" : "false"); });
      groups.forEach(function (g) {
        var key = g.dataset.group;
        // While searching, look everywhere except the favorites strip (no duplicate hits).
        var inScope = text ? key !== "fav" : (show === "all" || show === key);
        var hits = 0;
        g.querySelectorAll("li[data-search]").forEach(function (li) {
          var ok = inScope && (!text || li.dataset.search.indexOf(text) >= 0);
          li.hidden = !ok;
          if (ok) hits++;
        });
        g.hidden = hits === 0;
        if (hits) any = true;
      });
      if (empty) {
        empty.hidden = any || !text;
        if (emptyQ) emptyQ.textContent = "“" + (q ? q.value.trim() : "") + "”";
      }
    }
    chips.forEach(function (c) {
      c.addEventListener("click", function () {
        show = c.dataset.show;
        try { sessionStorage.setItem("atlas-portal-show", show); } catch (e) { /* storage off */ }
        if (q && q.value) q.value = "";
        apply();
      });
    });
    if (q) {
      q.addEventListener("input", apply);
      q.addEventListener("keydown", function (e) {
        if (e.key === "Escape" && q.value) { e.preventDefault(); q.value = ""; apply(); }
        if (e.key === "Enter") {
          var first = root.querySelector(".p-groups li[data-search]:not([hidden]) a");
          if (first) { e.preventDefault(); window.open(first.href, "_blank", "noopener,noreferrer"); }
        }
        if (e.key === "ArrowDown") {
          var link = root.querySelector(".p-groups li[data-search]:not([hidden]) a");
          if (link) { e.preventDefault(); link.focus(); }
        }
      });
    }
    var clear = document.getElementById("p-clear");
    if (clear && q) clear.addEventListener("click", function () { q.value = ""; apply(); q.focus(); });
    slashFocuses(q);
    apply();
  }

  // "/" anywhere outside a field focuses the search box.
  function slashFocuses(q) {
    if (!q) return;
    document.addEventListener("keydown", function (e) {
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
      var el = document.activeElement;
      if (el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable)) return;
      e.preventDefault();
      q.focus();
      q.select();
    });
  }

  // ------------------------------------------------------------ New Tab search (login screen)
  // A typed address -> its URL; anything else -> null (shortcut match or Google search).
  // IPs, localhost and name:port are LAN boxes (http); dotted names get https.
  // shortcut: any dotted word with a 2+ letter last label counts as a domain ("file.txt"
  // opens https://file.txt); add a TLD list only if that bites.
  function addressOf(text) {
    var t = text.trim();
    if (!t || /\s/.test(t)) return null;
    if (/^https?:\/\/[^\/\s]/i.test(t)) return t;
    var m = /^([a-z0-9.-]+)(:\d{1,5})?([\/?#]\S*)?$/i.exec(t);
    if (!m) return null;
    var host = m[1].toLowerCase();
    var ip = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    if (ip) return ip.slice(1).every(function (n) { return +n < 256; }) ? "http://" + t : null;
    if (host === "localhost" || (m[2] && /^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(host))) return "http://" + t;
    return /^([a-z0-9-]+\.)+[a-z]{2,}$/.test(host) ? "https://" + t : null;
  }

  function wireNewTab() {
    var q = document.getElementById("nt-q"), list = document.getElementById("nt-list");
    if (!q || !list) return;
    var tpl = document.getElementById("nt-ico");
    var icons = tpl ? tpl.content.querySelectorAll("svg") : [];
    // The catalog below is the index: one entry per address, its tile icon reused.
    var seen = {}, items = [];
    document.querySelectorAll(".p-groups li[data-search] a.p-link").forEach(function (a) {
      if (seen[a.href]) return;
      seen[a.href] = true;
      var name = a.querySelector(".p-name"), desc = a.querySelector(".p-desc");
      items.push({ href: a.href, search: a.parentNode.dataset.search, ico: a.querySelector(".p-ico"),
                   name: name ? name.textContent : a.href, lname: (name ? name.textContent : "").toLowerCase(),
                   desc: desc ? desc.textContent.trim() : "" });
    });
    var opts = [], active = 0;

    function option(href, ico, name, desc, kind) {
      var a = document.createElement("a");
      a.className = "nt-opt" + (kind ? " " + kind : "");
      a.href = href;
      a.id = "nt-o-" + opts.length;
      a.tabIndex = -1;
      a.setAttribute("role", "option");
      a.setAttribute("rel", "noreferrer");
      if (ico) a.appendChild(ico.cloneNode(true));
      var text = document.createElement("span");
      text.className = "p-text";
      var n = document.createElement("span");
      n.className = "p-name";
      n.textContent = name;
      text.appendChild(n);
      if (desc) {
        var d = document.createElement("span");
        d.className = "p-desc";
        d.textContent = desc;
        text.appendChild(d);
      }
      a.appendChild(text);
      a.addEventListener("mousemove", function () { if (opts[active] !== a) select(opts.indexOf(a)); });
      opts.push(a);
      list.appendChild(a);
    }
    function select(i) {
      opts.forEach(function (o, k) { o.setAttribute("aria-selected", k === i ? "true" : "false"); });
      active = i;
      if (opts[i]) { q.setAttribute("aria-activedescendant", opts[i].id); opts[i].scrollIntoView({ block: "nearest" }); }
    }
    function show(on) {
      list.hidden = !on;
      q.setAttribute("aria-expanded", on ? "true" : "false");
      if (!on) q.removeAttribute("aria-activedescendant");
    }
    function render() {
      var text = q.value.trim(), low = text.toLowerCase();
      list.textContent = "";
      opts = [];
      if (!text) { show(false); return; }
      var url = addressOf(text);
      if (url) option(url, icons[1], url.replace(/^https?:\/\//, ""), "Open this address", "nt-go");
      items.map(function (it) {
        var rank = it.lname.indexOf(low) === 0 ? 0 : it.lname.indexOf(low) > 0 ? 1 : it.search.indexOf(low) >= 0 ? 2 : -1;
        return { it: it, rank: rank };
      }).filter(function (x) { return x.rank >= 0; })
        .sort(function (a, b) { return a.rank - b.rank; })
        .slice(0, 6)
        .forEach(function (x) { option(x.it.href, x.it.ico, x.it.name, x.it.desc); });
      option(google(text), icons[0], "Search Google for “" + text + "”", "", "nt-web");
      select(0);
      show(true);
      if (!url) suggest(text);
    }
    function google(text) { return "https://www.google.com/search?q=" + encodeURIComponent(text); }
    // Google's suggestions, through atlas (/suggest): appended when they arrive, without moving
    // the highlighted row. Addresses are never sent.
    var cache = {}, timer = 0, inflight = null;
    function addSuggestions(text, words) {
      if (q.value.trim() !== text || list.hidden) return;
      words.forEach(function (w) {
        if (w.toLowerCase() !== text.toLowerCase()) option(google(w), icons[0], w, "", "nt-web nt-sug");
      });
    }
    function suggest(text) {
      clearTimeout(timer);
      if (inflight) inflight.abort();
      if (cache[text]) { addSuggestions(text, cache[text]); return; }
      timer = setTimeout(function () {
        inflight = new AbortController();
        fetch("/suggest?q=" + encodeURIComponent(text), { signal: inflight.signal, headers: { Accept: "application/json" } })
          .then(function (r) { return r.ok ? r.json() : []; })
          .then(function (words) { cache[text] = words; addSuggestions(text, words); })
          .catch(function () { /* aborted or offline: the typed query row is still there */ });
      }, 120);
    }
    function go(href, newTab) {
      if (newTab) window.open(href, "_blank", "noopener,noreferrer");
      else location.assign(href);
    }
    q.addEventListener("input", render);
    q.addEventListener("focus", function () { if (q.value.trim()) render(); });
    q.addEventListener("blur", function () { show(false); });
    // Keep focus in the box while clicking a row; the row is a real link and navigates itself.
    list.addEventListener("mousedown", function (e) { e.preventDefault(); });
    q.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        if (list.hidden) { if (q.value.trim()) render(); e.preventDefault(); return; }
        e.preventDefault();
        select((active + (e.key === "ArrowDown" ? 1 : opts.length - 1)) % opts.length);
      } else if (e.key === "Enter" && !e.isComposing) {
        if (!q.value.trim()) return;
        e.preventDefault();
        if (list.hidden) render();
        go(opts[active].href, e.ctrlKey || e.metaKey);
      } else if (e.key === "Escape") {
        e.preventDefault();
        if (!list.hidden) show(false);
        else { q.value = ""; render(); }
      }
    });
    slashFocuses(q);
    // autofocus is ignored when the page is restored from the back/forward cache.
    var login = document.getElementById("login");
    window.addEventListener("pageshow", function () { if (!login || !login.classList.contains("open")) q.focus(); });
  }


  // ------------------------------------------------------------ login over the shortcuts (ADR-049)
  // The form is always in the page (password managers see it); the button only shows it.
  function wireLoginOverlay() {
    var box = document.getElementById("login");
    if (!box || !box.classList.contains("login-overlay")) return;
    var page = document.querySelector("[data-portal]");
    var opener = null;
    function open(e) {
      if (e) { e.preventDefault(); opener = e.currentTarget; }
      box.classList.add("open");
      if (page) page.inert = true;
      var user = document.getElementById("username");
      if (user) setTimeout(function () { user.focus(); }, 30);
    }
    function close(e) {
      if (e) e.preventDefault();
      box.classList.remove("open");
      if (page) page.inert = false;
      if (location.hash === "#login") history.replaceState(null, "", location.pathname + location.search);
      (opener || document.querySelector("[data-login-open]") || document.body).focus();
    }
    document.querySelectorAll("[data-login-open]").forEach(function (a) { a.addEventListener("click", open); });
    box.querySelectorAll("[data-login-close]").forEach(function (a) { a.addEventListener("click", close); });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && box.classList.contains("open")) close(e);
    });
    if (box.classList.contains("open") || location.hash === "#login") open();
  }

  document.addEventListener("DOMContentLoaded", function () {
    wireLoginOverlay();
    wirePortal();
    wireNewTab();
    wireFacets(document);
    wireSort(document);
    wireSide();
    wrapTables(document);
    wireDropdowns();
    wireBars(document);
    wireBoard(document);
    wireRadioPills(document);
    wirePalette();
    wireCopy(document);
    var btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.addEventListener("click", function () {
        var dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
        var current = document.documentElement.dataset.theme || (dark ? "dark" : "light");
        var next = current === "dark" ? "light" : "dark";
        applyTheme(next);
        try { localStorage.setItem("atlas-theme", next); } catch (e) { /* private mode */ }
        if (window.atlasTopology) window.atlasTopology.redraw();
      });
    }
    wireSegFilters(document);
    wireSearch(document);
    wireTabs(document);
  });

  // htmx swaps in new rows: re-run the search filter so it stays applied.
  document.addEventListener("htmx:afterSwap", function (e) { wireTabs(e.target); wireBars(e.target); wrapTables(e.target); });
})();
