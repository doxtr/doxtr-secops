(function (root) {
  "use strict";

  var ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?$/;
  var SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
  var TIER_CODE_RE = /(?:^|[\s(])(?:CR|RL|C|P)(\d)(?:$|[\s)])/i;
  var EXPOSURE_ORDER = { internet: 5, partner: 4, dmz: 3, intranet: 2, isolated: 1 };
  var FACET_ORDER = ["vs", "art", "team", "target", "priority", "state", "pi", "sprint", "type"];
  var FACET_LABELS = {
    vs: "Value Stream",
    art: "ART",
    team: "Team",
    target: "App / Target",
    priority: "Priority",
    state: "State",
    pi: "PI",
    sprint: "Sprint",
    type: "Type",
  };

  function parseNumeric(text) {
    if (text === null || text === undefined) return null;
    var s = String(text).trim();
    if (!s || s === "-" || s === "–" || s === "—") return null;
    if (ISO_DATE_RE.test(s)) return null;
    var cleaned = s.replace(/[%,'\s]/g, "");
    if (!/^[-+]?\d+(?:\.\d+)?$/.test(cleaned)) return null;
    var n = Number(cleaned);
    return Number.isFinite(n) ? n : null;
  }

  function parseSeverityRank(text) {
    if (text === null || text === undefined) return null;
    var low = String(text).trim().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(SEVERITY_ORDER, low)) {
      return SEVERITY_ORDER[low];
    }
    var m = low.match(TIER_CODE_RE);
    if (m) {
      return 100 - Number(m[1]);
    }
    if (low.indexOf("immediate") === 0) return 4;
    if (low.indexOf("urgent") === 0) return 3;
    if (low.indexOf("scheduled") === 0) return 2;
    if (low.indexOf("defer") === 0) return 1;
    if (low.indexOf("critical") === 0) return 4;
    if (low.indexOf("high") === 0) return 3;
    if (low.indexOf("medium") === 0) return 2;
    if (low.indexOf("low") === 0) return 1;
    return null;
  }

  function parseExposureRank(text) {
    if (text === null || text === undefined) return null;
    var low = String(text).trim().toLowerCase();
    if (!low || low === "-") return null;
    var cleaned = low.replace(/\[bridge\]/g, "");
    var parts = cleaned.split(/[\s,;]+/).filter(Boolean);
    if (!parts.length) return null;
    var best = 0;
    for (var i = 0; i < parts.length; i++) {
      if (!Object.prototype.hasOwnProperty.call(EXPOSURE_ORDER, parts[i])) {
        return null;
      }
      if (EXPOSURE_ORDER[parts[i]] > best) {
        best = EXPOSURE_ORDER[parts[i]];
      }
    }
    if (!best) return null;
    var isBridge = low.indexOf("[bridge]") !== -1 || (parts.indexOf("intranet") !== -1 && best >= 3);
    return best * 10 + (isBridge ? 1 : 0);
  }

  function compareValues(aText, bText, direction) {
    var a = String(aText || "").trim();
    var b = String(bText || "").trim();
    if (!a && !b) return 0;
    if (!a || a === "-") return 1;
    if (!b || b === "-") return -1;

    var mult = direction === "desc" ? -1 : 1;

    var aSev = parseSeverityRank(a);
    var bSev = parseSeverityRank(b);
    if (aSev !== null && bSev !== null) {
      if (aSev < bSev) return -1 * mult;
      if (aSev > bSev) return 1 * mult;
      return 0;
    }

    var aExp = parseExposureRank(a);
    var bExp = parseExposureRank(b);
    if (aExp !== null && bExp !== null) {
      if (aExp < bExp) return -1 * mult;
      if (aExp > bExp) return 1 * mult;
      return 0;
    }

    if (ISO_DATE_RE.test(a) && ISO_DATE_RE.test(b)) {
      return a.localeCompare(b) * mult;
    }

    var aNum = parseNumeric(a);
    var bNum = parseNumeric(b);
    if (aNum !== null && bNum !== null) {
      if (aNum < bNum) return -1 * mult;
      if (aNum > bNum) return 1 * mult;
      return 0;
    }

    return a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" }) * mult;
  }

  function tokenizeFilterQuery(query) {
    var tokens = [];
    var s = String(query || "").trim();
    var i = 0;
    while (i < s.length) {
      while (i < s.length && /\s/.test(s[i])) i++;
      if (i >= s.length) break;
      var neg = false;
      if (s[i] === "!") {
        neg = true;
        i++;
      }
      if (i >= s.length) break;
      var term = "";
      if (s[i] === '"' || s[i] === "'") {
        var q = s[i++];
        while (i < s.length && s[i] !== q) {
          term += s[i++];
        }
        if (i < s.length && s[i] === q) i++;
      } else {
        while (i < s.length && !/\s/.test(s[i])) {
          term += s[i++];
        }
      }
      if (term) {
        tokens.push({ negate: neg, term: term.toLowerCase() });
      }
    }
    return tokens;
  }

  function matchesFilterQuery(rowText, query) {
    var tokens = tokenizeFilterQuery(query);
    if (!tokens.length) return true;
    var hay = String(rowText || "").toLowerCase();
    for (var i = 0; i < tokens.length; i++) {
      var tok = tokens[i];
      var found = hay.indexOf(tok.term) !== -1;
      if (tok.negate && found) return false;
      if (!tok.negate && !found) return false;
    }
    return true;
  }

  function sortRowRecords(records, colIndex, direction) {
    if (direction === "none") {
      return records.slice().sort(function (a, b) {
        return a.origIndex - b.origIndex;
      });
    }
    return records.slice().sort(function (a, b) {
      var cmp = compareValues(a.cells[colIndex], b.cells[colIndex], direction);
      return cmp !== 0 ? cmp : a.origIndex - b.origIndex;
    });
  }

  function matchesFacetSelection(rowMeta, activeFacets) {
    if (!activeFacets) return true;
    var keys = Object.keys(activeFacets);
    for (var i = 0; i < keys.length; i++) {
      var k = keys[i];
      var selected = activeFacets[k];
      if (!selected || !selected.length) continue;
      var val = rowMeta && rowMeta[k] !== undefined && rowMeta[k] !== null ? String(rowMeta[k]) : "";
      if (selected.indexOf(val) === -1) return false;
    }
    return true;
  }

  function sortFacetOptionValues(facetKey, values) {
    return values.slice().sort(function (a, b) {
      if (facetKey === "priority") {
        var ra = parseSeverityRank(a);
        var rb = parseSeverityRank(b);
        if (ra !== null && rb !== null && ra !== rb) return rb - ra;
      }
      if (facetKey === "state") {
        if (a === "open" && b !== "open") return -1;
        if (b === "open" && a !== "open") return 1;
      }
      return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
    });
  }

  function computeFacetOptions(rowMetas, activeFacets, facetKeys) {
    var keys = facetKeys && facetKeys.length ? facetKeys : FACET_ORDER;
    var out = {};
    keys.forEach(function (k) {
      var otherActive = {};
      Object.keys(activeFacets || {}).forEach(function (ak) {
        if (ak !== k && activeFacets[ak] && activeFacets[ak].length) {
          otherActive[ak] = activeFacets[ak];
        }
      });
      var counts = {};
      var allSeen = {};
      (rowMetas || []).forEach(function (rm) {
        var rawVal = rm && rm[k] !== undefined && rm[k] !== null ? String(rm[k]).trim() : "";
        if (!rawVal) return;
        allSeen[rawVal] = true;
        if (matchesFacetSelection(rm, otherActive)) {
          counts[rawVal] = (counts[rawVal] || 0) + 1;
        }
      });
      var selectedList = (activeFacets && activeFacets[k]) ? activeFacets[k] : [];
      var vals = sortFacetOptionValues(k, Object.keys(allSeen));
      var items = [];
      vals.forEach(function (v) {
        var c = counts[v] || 0;
        var isActive = selectedList.indexOf(v) !== -1;
        if (c > 0 || isActive) {
          items.push({ value: v, count: c, active: isActive });
        }
      });
      if (items.length > 0) {
        out[k] = items;
      }
    });
    return out;
  }

  function readContainerRowMetas(container) {
    var scriptEl = container.querySelector("script.doxtr-secops-row-meta");
    if (!scriptEl) return [];
    try {
      var parsed = JSON.parse(scriptEl.textContent || "[]");
      return Array.isArray(parsed) ? parsed : [];
    } catch (_err) {
      return [];
    }
  }

  function readCardFacetMeta(card) {
    return {
      vs: card.getAttribute("data-secops-vs") || "",
      art: card.getAttribute("data-secops-art") || "",
      team: card.getAttribute("data-secops-team") || "",
      target: card.getAttribute("data-secops-target") || "",
      priority: card.getAttribute("data-secops-priority") || "",
      state: card.getAttribute("data-secops-state") || "",
    };
  }

  function initSecopsContainer(container) {
    var table = container.querySelector("table.doxtr-secops-table");
    if (!table || table.dataset.secopsInit === "1") return;
    table.dataset.secopsInit = "1";

    var tbody = table.querySelector("tbody");
    if (!tbody) return;

    var rowMetas = readContainerRowMetas(container);
    var dataTrs = Array.prototype.slice.call(tbody.querySelectorAll("tr"));
    dataTrs.forEach(function (tr, idx) {
      tr.dataset.secopsOrigIndex = String(idx);
    });

    var filterInput = container.querySelector(".doxtr-secops-filter-input");
    var countBadge = container.querySelector(".doxtr-secops-count");
    var pageFacets = {};
    var localFacets = {};

    function applyFilter() {
      var q = filterInput ? filterInput.value : "";
      var visible = 0;
      dataTrs.forEach(function (tr, idx) {
        var rm = rowMetas[idx] || {};
        var okText = matchesFilterQuery(tr.textContent || "", q);
        var okPage = matchesFacetSelection(rm, pageFacets);
        var okLocal = matchesFacetSelection(rm, localFacets);
        var ok = okText && okPage && okLocal;
        tr.classList.toggle("doxtr-secops-hidden", !ok);
        if (ok) visible++;
      });
      if (countBadge) {
        countBadge.textContent = visible + " of " + dataTrs.length + " rows";
      }
    }

    container._secopsSetPageFacets = function (facets) {
      pageFacets = facets || {};
      applyFilter();
    };
    container._secopsSetLocalFacets = function (facets) {
      localFacets = facets || {};
      applyFilter();
    };
    container._secopsRowMetas = rowMetas;

    if (filterInput) {
      filterInput.addEventListener("input", applyFilter);
    }

    if (container.classList.contains("doxtr-secops-sortable")) {
      var headerRows = table.querySelectorAll("thead tr");
      var sortHeaderRow = headerRows.length ? headerRows[headerRows.length - 1] : null;
      if (sortHeaderRow) {
        var ths = Array.prototype.slice.call(sortHeaderRow.querySelectorAll("th, td"));
        ths.forEach(function (th, colIdx) {
          th.setAttribute("tabindex", "0");
          th.setAttribute("role", "button");
          th.setAttribute("aria-sort", "none");

          var indicator = document.createElement("span");
          indicator.className = "doxtr-secops-sort-indicator";
          indicator.setAttribute("aria-hidden", "true");
          indicator.textContent = "⇅";
          th.appendChild(indicator);

          function triggerSort() {
            var cur = th.getAttribute("aria-sort") || "none";
            var next = cur === "none" ? "ascending" : cur === "ascending" ? "descending" : "none";

            ths.forEach(function (other) {
              if (other !== th) {
                other.setAttribute("aria-sort", "none");
                var ind = other.querySelector(".doxtr-secops-sort-indicator");
                if (ind) ind.textContent = "⇅";
              }
            });

            th.setAttribute("aria-sort", next);
            indicator.textContent = next === "ascending" ? "▲" : next === "descending" ? "▼" : "⇅";

            var dir = next === "ascending" ? "asc" : next === "descending" ? "desc" : "none";
            var records = dataTrs.map(function (tr) {
              var cells = Array.prototype.slice.call(tr.children).map(function (c) {
                return c.textContent || "";
              });
              return {
                tr: tr,
                origIndex: Number(tr.dataset.secopsOrigIndex || 0),
                cells: cells,
              };
            });

            var sorted = sortRowRecords(records, colIdx, dir);
            sorted.forEach(function (rec) {
              tbody.appendChild(rec.tr);
            });
          }

          th.addEventListener("click", triggerSort);
          th.addEventListener("keydown", function (ev) {
            if (ev.key === "Enter" || ev.key === " ") {
              ev.preventDefault();
              triggerSort();
            }
          });
        });
      }
    }
  }

  function initFilterBar(bar) {
    if (bar.dataset.secopsBarInit === "1") return;
    bar.dataset.secopsBarInit = "1";

    var isLocal = bar.getAttribute("data-secops-local") === "1";
    var scope = bar.getAttribute("data-secops-scope") || "default";
    var rawFacets = bar.getAttribute("data-secops-facets") || "vs,art,team,target,priority,state,pi";
    var facetKeys = rawFacets.split(/[\s,;]+/).map(function (s) { return s.trim().toLowerCase(); }).filter(Boolean);

    var targetContainers = [];
    var targetCards = [];
    var allRowMetas = [];

    if (isLocal) {
      var own = bar.closest(".doxtr-secops-container");
      if (own) {
        targetContainers.push(own);
        allRowMetas = own._secopsRowMetas || readContainerRowMetas(own);
      }
    } else {
      var containers = document.querySelectorAll(".doxtr-secops-container");
      for (var i = 0; i < containers.length; i++) {
        var c = containers[i];
        var tb = c.querySelector(".doxtr-secops-toolbar");
        var cScope = tb ? (tb.getAttribute("data-secops-scope") || "default") : "default";
        if (cScope === scope) {
          targetContainers.push(c);
          var rms = c._secopsRowMetas || readContainerRowMetas(c);
          allRowMetas = allRowMetas.concat(rms);
        }
      }
      var strips = document.querySelectorAll(".doxtr-secops-health-strip");
      for (var j = 0; j < strips.length; j++) {
        var st = strips[j];
        var sScope = st.getAttribute("data-secops-scope") || "default";
        if (sScope === scope) {
          var cards = st.querySelectorAll(".doxtr-secops-health-card");
          for (var k = 0; k < cards.length; k++) {
            targetCards.push(cards[k]);
            if (targetContainers.length === 0) {
              allRowMetas.push(readCardFacetMeta(cards[k]));
            }
          }
        }
      }
    }

    var activeFacets = {};
    var bodyWrap = document.createElement("div");
    bodyWrap.className = "doxtr-secops-filter-bar-body";
    bar.appendChild(bodyWrap);

    function applySelections() {
      targetContainers.forEach(function (c) {
        if (isLocal && typeof c._secopsSetLocalFacets === "function") {
          c._secopsSetLocalFacets(activeFacets);
        } else if (!isLocal && typeof c._secopsSetPageFacets === "function") {
          c._secopsSetPageFacets(activeFacets);
        }
      });
      if (!isLocal) {
        targetCards.forEach(function (card) {
          var ok = matchesFacetSelection(readCardFacetMeta(card), activeFacets);
          card.classList.toggle("doxtr-secops-hidden", !ok);
        });
      }
      renderBar();
    }

    function renderBar() {
      bodyWrap.innerHTML = "";
      var optionsByFacet = computeFacetOptions(allRowMetas, activeFacets, facetKeys);
      var hasAny = false;
      var hasActive = false;

      facetKeys.forEach(function (fk) {
        var opts = optionsByFacet[fk];
        if (!opts || !opts.length) return;
        hasAny = true;

        var row = document.createElement("div");
        row.className = "doxtr-secops-facet-row";

        var lbl = document.createElement("span");
        lbl.className = "doxtr-secops-facet-label";
        lbl.textContent = (FACET_LABELS[fk] || fk) + ":";
        row.appendChild(lbl);

        var pills = document.createElement("div");
        pills.className = "doxtr-secops-facet-pills";

        opts.forEach(function (opt) {
          if (opt.active) hasActive = true;
          var btn = document.createElement("button");
          btn.type = "button";
          btn.className = "doxtr-secops-pill" + (opt.active ? " is-active" : "");
          btn.setAttribute("aria-pressed", opt.active ? "true" : "false");

          var txtSpan = document.createElement("span");
          txtSpan.textContent = opt.value;
          btn.appendChild(txtSpan);

          var cntSpan = document.createElement("span");
          cntSpan.className = "doxtr-secops-pill-count";
          cntSpan.textContent = String(opt.count);
          btn.appendChild(cntSpan);

          btn.addEventListener("click", function () {
            var list = activeFacets[fk] ? activeFacets[fk].slice() : [];
            var pos = list.indexOf(opt.value);
            if (pos === -1) {
              list.push(opt.value);
            } else {
              list.splice(pos, 1);
            }
            if (list.length) {
              activeFacets[fk] = list;
            } else {
              delete activeFacets[fk];
            }
            applySelections();
          });
          pills.appendChild(btn);
        });

        row.appendChild(pills);
        bodyWrap.appendChild(row);
      });

      if (hasActive) {
        var ctrlRow = document.createElement("div");
        ctrlRow.className = "doxtr-secops-facet-actions";
        var resetBtn = document.createElement("button");
        resetBtn.type = "button";
        resetBtn.className = "doxtr-secops-pill doxtr-secops-pill-reset";
        resetBtn.textContent = "Reset filters";
        resetBtn.addEventListener("click", function () {
          activeFacets = {};
          applySelections();
        });
        ctrlRow.appendChild(resetBtn);
        bodyWrap.appendChild(ctrlRow);
      }

      bar.classList.toggle("doxtr-secops-hidden", !hasAny);
    }

    renderBar();
  }

  function initAllSecopsTables() {
    if (typeof document === "undefined") return;
    var containers = document.querySelectorAll(".doxtr-secops-container");
    for (var i = 0; i < containers.length; i++) {
      initSecopsContainer(containers[i]);
    }
    var bars = document.querySelectorAll(".doxtr-secops-filter-bar");
    for (var j = 0; j < bars.length; j++) {
      initFilterBar(bars[j]);
    }
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initAllSecopsTables);
    } else {
      initAllSecopsTables();
    }
  }

  var api = {
    FACET_ORDER: FACET_ORDER,
    FACET_LABELS: FACET_LABELS,
    parseNumeric: parseNumeric,
    parseSeverityRank: parseSeverityRank,
    parseExposureRank: parseExposureRank,
    compareValues: compareValues,
    tokenizeFilterQuery: tokenizeFilterQuery,
    matchesFilterQuery: matchesFilterQuery,
    matchesFacetSelection: matchesFacetSelection,
    computeFacetOptions: computeFacetOptions,
    sortRowRecords: sortRowRecords,
    initAllSecopsTables: initAllSecopsTables,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.__doxtrSecops = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
