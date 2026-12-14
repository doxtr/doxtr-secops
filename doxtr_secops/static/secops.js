(function (root) {
  "use strict";

  var ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?$/;
  var SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
  var TIER_CODE_RE = /(?:^|[\s(])(?:CR|RL|C|P)(\d)(?:$|[\s)])/i;
  var EXPOSURE_ORDER = { internet: 5, partner: 4, dmz: 3, intranet: 2, isolated: 1 };
  var FACET_ORDER = ["vs", "art", "team", "target", "category", "kev", "priority", "severity", "status", "state", "pi", "sprint", "type"];
  var FACET_LABELS = {
    vs: "Value Stream",
    art: "ART",
    team: "Team",
    target: "App / Target",
    category: "Category",
    kev: "KEV",
    priority: "Priority",
    severity: "Severity",
    status: "Work Status",
    state: "State",
    pi: "PI",
    sprint: "Sprint",
    type: "Type",
  };
  var CATEGORY_TYPE_ORDER = {
    "cve": 0,
    "security advisory": 1,
    "incident": 2,
    "bug bounty": 3,
    "risk": 4,
  };
  var TYPE_LABEL_MAP = {
    cve: "CVE",
    advisory: "Security Advisory",
    secadv: "Security Advisory",
    security_advisory: "Security Advisory",
    "security-advisory": "Security Advisory",
    "security advisory": "Security Advisory",
    risk: "Risk",
    bug_bounty: "Bug Bounty",
    "bug-bounty": "Bug Bounty",
    "bug bounty": "Bug Bounty",
    bugbounty: "Bug Bounty",
    incident: "Incident",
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

  function extractFacetValues(rowMeta, key) {
    if (!rowMeta || rowMeta[key] === undefined || rowMeta[key] === null) return [];
    var raw = rowMeta[key];
    var items = Array.isArray(raw) ? raw : [raw];
    var seen = {};
    var out = [];
    for (var i = 0; i < items.length; i++) {
      var val = items[i] !== undefined && items[i] !== null ? String(items[i]).trim() : "";
      if (val && !seen[val]) {
        seen[val] = true;
        out.push(val);
      }
    }
    return out;
  }

  function categoryRank(label) {
    var s = String(label || "").trim();
    var isKev = /\(kev\)$/i.test(s);
    var base = s.replace(/\s*\(kev\)$/i, "").trim().toLowerCase();
    var baseRank = Object.prototype.hasOwnProperty.call(CATEGORY_TYPE_ORDER, base) ? CATEGORY_TYPE_ORDER[base] : 99;
    return (isKev ? 0 : 100) + baseRank;
  }

  function workStatusRank(label) {
    var low = String(label || "").trim().toLowerCase().replace(/[_-]+/g, " ");
    if (low === "in progress") return 0;
    if (low === "unpatched") return 1;
    if (low === "open") return 2;
    if (low === "closed") return 3;
    return 4;
  }

  function matchesFacetSelection(rowMeta, activeFacets) {
    if (!activeFacets) return true;
    var keys = Object.keys(activeFacets);
    for (var i = 0; i < keys.length; i++) {
      var k = keys[i];
      var selected = activeFacets[k];
      if (!selected || !selected.length) continue;
      var vals = extractFacetValues(rowMeta, k);
      var hit = false;
      for (var j = 0; j < vals.length; j++) {
        if (selected.indexOf(vals[j]) !== -1) {
          hit = true;
          break;
        }
      }
      if (!hit) return false;
    }
    return true;
  }

  function sortFacetOptionValues(facetKey, values) {
    return values.slice().sort(function (a, b) {
      if (facetKey === "priority" || facetKey === "severity") {
        var ra = parseSeverityRank(a);
        var rb = parseSeverityRank(b);
        if (ra !== null && rb !== null && ra !== rb) return rb - ra;
      }
      if (facetKey === "category") {
        var ca = categoryRank(a);
        var cb = categoryRank(b);
        if (ca !== cb) return ca - cb;
      }
      if (facetKey === "kev") {
        var ka = String(a).trim().toLowerCase().indexOf("kev") === 0 ? 0 : 1;
        var kb = String(b).trim().toLowerCase().indexOf("kev") === 0 ? 0 : 1;
        if (ka !== kb) return ka - kb;
      }
      if (facetKey === "status") {
        var wa = workStatusRank(a);
        var wb = workStatusRank(b);
        if (wa !== wb) return wa - wb;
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
        var valsForRow = extractFacetValues(rm, k);
        if (!valsForRow.length) return;
        var matchesOther = matchesFacetSelection(rm, otherActive);
        valsForRow.forEach(function (rawVal) {
          allSeen[rawVal] = true;
          if (matchesOther) {
            counts[rawVal] = (counts[rawVal] || 0) + 1;
          }
        });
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
    var targetDashboards = [];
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
      var dashes = document.querySelectorAll(".doxtr-secops-findings-dash");
      for (var d = 0; d < dashes.length; d++) {
        var dash = dashes[d];
        var dScope = dash.getAttribute("data-secops-scope") || "default";
        if (dScope === scope) {
          targetDashboards.push(dash);
          if (targetContainers.length === 0 && Array.isArray(dash._secopsRowMetas)) {
            allRowMetas = allRowMetas.concat(dash._secopsRowMetas);
          }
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
            if (targetContainers.length === 0 && targetDashboards.length === 0) {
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
        targetDashboards.forEach(function (dash) {
          if (typeof dash._secopsSetPageFacets === "function") {
            dash._secopsSetPageFacets(activeFacets);
          }
        });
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

  function normalizeFindingGroupKey(raw) {
    var low = String(raw || "type-kev").trim().toLowerCase();
    if (low === "type-kev" || low === "type_kev" || low === "cve-kev" || low === "cve_kev" || low === "category") {
      return "type-kev";
    }
    if (low === "type" || low === "item_type") return "type";
    if (low === "kev") return "kev";
    if (low === "priority" || low === "prio" || low === "ssvc") return "priority";
    if (low === "severity") return "severity";
    if (low === "status" || low === "work-state" || low === "work_state" || low === "workstatus") return "status";
    if (low === "pi") return "pi";
    if (low === "" || low === "none") return "none";
    return low;
  }

  function resolveFindingTypeLabel(rec) {
    if (rec && rec.type_label) return String(rec.type_label);
    var raw = rec && rec.type ? String(rec.type).trim().toLowerCase() : "";
    if (Object.prototype.hasOwnProperty.call(TYPE_LABEL_MAP, raw)) return TYPE_LABEL_MAP[raw];
    return raw ? raw.toUpperCase() : "Finding";
  }

  function resolveFindingIsKev(rec) {
    if (!rec) return false;
    if (typeof rec.is_kev === "boolean") return rec.is_kev;
    return String(rec.kev || "").trim().toLowerCase() === "kev";
  }

  function findingGroupLabel(rec, groupBy) {
    var gb = normalizeFindingGroupKey(groupBy);
    var tLbl = resolveFindingTypeLabel(rec);
    var isKev = resolveFindingIsKev(rec);
    if (gb === "type-kev") {
      if (rec && rec.category) return String(rec.category);
      return isKev ? (tLbl + " (KEV)") : tLbl;
    }
    if (gb === "type") return tLbl;
    if (gb === "kev") return isKev ? "KEV" : "Non-KEV";
    if (gb === "priority") return (rec && rec.priority) ? String(rec.priority) : "Unknown Priority";
    if (gb === "severity") return (rec && rec.severity) ? String(rec.severity).toUpperCase() : "UNKNOWN";
    if (gb === "status") {
      var ws = String((rec && (rec.work_state || rec.status)) || "").trim().toLowerCase().replace(/[_-]+/g, " ");
      if (ws === "in progress") return "In Progress";
      if (ws === "unpatched") return "Unpatched";
      if (ws === "closed") return "Closed";
      return (rec && rec.status) ? String(rec.status) : "Unpatched";
    }
    if (gb === "pi") {
      var pis = extractFacetValues(rec, "pi");
      return pis.length ? pis[0] : "Unplanned";
    }
    if (gb === "team" || gb === "art" || gb === "vs") {
      var vals = extractFacetValues(rec, gb);
      return vals.length ? vals[0] : "Unassigned";
    }
    return "All Active Findings";
  }

  function compareFindingGroupLabels(a, b, groupBy) {
    var gb = normalizeFindingGroupKey(groupBy);
    if (gb === "type-kev" || gb === "type") {
      var ca = categoryRank(a);
      var cb = categoryRank(b);
      if (ca !== cb) return ca - cb;
    } else if (gb === "kev") {
      var ka = a === "KEV" ? 0 : 1;
      var kb = b === "KEV" ? 0 : 1;
      if (ka !== kb) return ka - kb;
    } else if (gb === "priority" || gb === "severity") {
      var ra = parseSeverityRank(a);
      var rb = parseSeverityRank(b);
      if (ra !== null && rb !== null && ra !== rb) return rb - ra;
    } else if (gb === "status") {
      var wa = workStatusRank(a);
      var wb = workStatusRank(b);
      if (wa !== wb) return wa - wb;
    } else if (gb === "pi") {
      var ua = (a === "Unplanned" || a === "Closed (No PI)") ? 1 : 0;
      var ub = (b === "Unplanned" || b === "Closed (No PI)") ? 1 : 0;
      if (ua !== ub) return ua - ub;
    }
    return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
  }

  function groupFindingRecords(records, groupBy) {
    var gb = normalizeFindingGroupKey(groupBy);
    var buckets = {};
    (records || []).forEach(function (rec, pos) {
      var lbl = findingGroupLabel(rec, gb);
      if (!buckets[lbl]) buckets[lbl] = [];
      buckets[lbl].push({ rec: rec, pos: pos });
    });
    var labels = Object.keys(buckets).sort(function (a, b) {
      return compareFindingGroupLabels(a, b, gb);
    });
    return labels.map(function (lbl) {
      var sortedItems = buckets[lbl]
        .slice()
        .sort(function (a, b) {
          var ia = typeof a.rec.idx === "number" ? a.rec.idx : a.pos;
          var ib = typeof b.rec.idx === "number" ? b.rec.idx : b.pos;
          return ia - ib;
        })
        .map(function (entry) { return entry.rec; });
      return { label: lbl, items: sortedItems };
    });
  }

  function updateFindingsKpis(dash, matched) {
    var total = matched.length;
    var kevActive = 0;
    var kevTotal = 0;
    var inProg = 0;
    var unpatchedOnly = 0;
    var openExpTotal = 0;
    var overdueTotal = 0;
    var teamSet = {};
    var typeCounts = {};

    matched.forEach(function (m) {
      var openCnt = Number(m.open_count || 0);
      var inProgCnt = Number(m.in_progress_count || 0);
      var overCnt = Number(m.overdue_count || 0);
      if (resolveFindingIsKev(m)) {
        kevTotal += 1;
        if (openCnt > 0) kevActive += 1;
      }
      if (inProgCnt > 0) {
        inProg += 1;
      } else if (openCnt > 0) {
        unpatchedOnly += 1;
      }
      openExpTotal += openCnt;
      overdueTotal += overCnt;
      if (openCnt > 0) {
        extractFacetValues(m, "team").forEach(function (t) {
          if (t !== "Unassigned") teamSet[t] = true;
        });
      }
      var tl = resolveFindingTypeLabel(m);
      typeCounts[tl] = (typeCounts[tl] || 0) + 1;
    });

    var topTypes = Object.keys(typeCounts)
      .sort(function (a, b) {
        if (typeCounts[b] !== typeCounts[a]) return typeCounts[b] - typeCounts[a];
        return a.localeCompare(b);
      })
      .slice(0, 3)
      .map(function (tl) { return typeCounts[tl] + " " + tl; });

    var updates = {
      active: [String(total), topTypes.length ? topTypes.join(" \u00b7 ") : "No findings"],
      kev: [String(kevActive), kevTotal + " total KEV"],
      in_progress: [String(inProg), unpatchedOnly + " unpatched only"],
      open_exposures: [String(openExpTotal), overdueTotal + " overdue \u00b7 " + Object.keys(teamSet).length + " teams"],
    };

    Object.keys(updates).forEach(function (k) {
      var card = dash.querySelector('.doxtr-secops-kpi-card[data-secops-kpi="' + k + '"]');
      if (!card) return;
      var valEl = card.querySelector(".doxtr-secops-kpi-value");
      var subEl = card.querySelector(".doxtr-secops-kpi-sub");
      if (valEl) valEl.textContent = updates[k][0];
      if (subEl) subEl.textContent = updates[k][1];
    });
  }

  function initActiveFindingsDashboard(dash) {
    if (!dash || dash._secopsFindingsInit) return;
    dash._secopsFindingsInit = true;

    var metaScript = dash.querySelector("script.doxtr-secops-findings-meta");
    if (!metaScript) return;
    var metas = [];
    try {
      metas = JSON.parse(metaScript.textContent || "[]");
    } catch (e) {
      return;
    }
    dash._secopsRowMetas = metas;

    var cardByIdx = {};
    var cardEls = dash.querySelectorAll(".doxtr-secops-finding-card[data-secops-card-idx]");
    for (var i = 0; i < cardEls.length; i++) {
      var cardEl = cardEls[i];
      cardByIdx[String(cardEl.getAttribute("data-secops-card-idx"))] = cardEl;
    }

    var searchInput = dash.querySelector(".doxtr-secops-findings-search");
    var countEl = dash.querySelector(".doxtr-secops-findings-count");
    var groupsWrap = dash.querySelector(".doxtr-secops-findings-groups");
    var switcherBtns = dash.querySelectorAll(".doxtr-secops-group-switcher button[data-secops-group-opt]");

    var searchQuery = "";
    var pageFacets = {};
    var currentGroupBy = normalizeFindingGroupKey(dash.getAttribute("data-secops-group-by") || "type-kev");

    function render() {
      var matched = metas.filter(function (m) {
        return matchesFilterQuery(m.text || "", searchQuery) && matchesFacetSelection(m, pageFacets);
      });

      if (countEl) {
        if (matched.length === metas.length) {
          countEl.textContent = matched.length + (matched.length === 1 ? " finding" : " findings");
        } else {
          countEl.textContent = matched.length + " / " + metas.length + " findings";
        }
      }

      for (var b = 0; b < switcherBtns.length; b++) {
        var btn = switcherBtns[b];
        var opt = normalizeFindingGroupKey(btn.getAttribute("data-secops-group-opt") || "");
        var active = opt === currentGroupBy;
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
      }

      updateFindingsKpis(dash, matched);

      if (!groupsWrap) return;
      groupsWrap.innerHTML = "";
      var grouped = groupFindingRecords(matched, currentGroupBy);
      if (grouped.length === 0) {
        var empty = document.createElement("div");
        empty.className = "doxtr-secops-empty";
        empty.textContent = "No findings match the active filter criteria.";
        groupsWrap.appendChild(empty);
        return;
      }

      grouped.forEach(function (g) {
        var grpEl = document.createElement("div");
        grpEl.className = "doxtr-secops-findings-group";
        grpEl.setAttribute("data-secops-group-label", g.label);

        var headEl = document.createElement("div");
        headEl.className = "doxtr-secops-findings-group-head";
        headEl.appendChild(document.createTextNode(g.label + " "));
        var cntSpan = document.createElement("span");
        cntSpan.className = "doxtr-secops-group-count";
        cntSpan.textContent = "(" + g.items.length + ")";
        headEl.appendChild(cntSpan);
        grpEl.appendChild(headEl);

        var gridEl = document.createElement("div");
        gridEl.className = "doxtr-secops-findings-grid";
        g.items.forEach(function (m) {
          var card = cardByIdx[String(m.idx)];
          if (card) gridEl.appendChild(card);
        });
        grpEl.appendChild(gridEl);
        groupsWrap.appendChild(grpEl);
      });
    }

    dash._secopsSetPageFacets = function (facets) {
      pageFacets = facets || {};
      render();
    };

    if (searchInput) {
      searchInput.addEventListener("input", function () {
        searchQuery = searchInput.value || "";
        render();
      });
    }

    for (var j = 0; j < switcherBtns.length; j++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          currentGroupBy = normalizeFindingGroupKey(btn.getAttribute("data-secops-group-opt") || "type-kev");
          dash.setAttribute("data-secops-group-by", currentGroupBy);
          render();
        });
      })(switcherBtns[j]);
    }
  }

  function initAllSecopsTables() {
    if (typeof document === "undefined") return;
    var containers = document.querySelectorAll(".doxtr-secops-container");
    for (var i = 0; i < containers.length; i++) {
      initSecopsContainer(containers[i]);
    }
    var dashes = document.querySelectorAll(".doxtr-secops-findings-dash");
    for (var d = 0; d < dashes.length; d++) {
      initActiveFindingsDashboard(dashes[d]);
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
    groupFindingRecords: groupFindingRecords,
    initActiveFindingsDashboard: initActiveFindingsDashboard,
    initAllSecopsTables: initAllSecopsTables,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.__doxtrSecops = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
