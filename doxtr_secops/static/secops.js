(function (root) {
  "use strict";

  var ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?$/;
  var SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
  var TIER_CODE_RE = /(?:^|[\s(])(?:CR|RL|C|P)(\d)(?:$|[\s)])/i;
  var EXPOSURE_ORDER = { internet: 5, partner: 4, dmz: 3, intranet: 2, isolated: 1 };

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

  function initSecopsContainer(container) {
    var table = container.querySelector("table.doxtr-secops-table");
    if (!table || table.dataset.secopsInit === "1") return;
    table.dataset.secopsInit = "1";

    var tbody = table.querySelector("tbody");
    if (!tbody) return;

    var dataTrs = Array.prototype.slice.call(tbody.querySelectorAll("tr"));
    dataTrs.forEach(function (tr, idx) {
      tr.dataset.secopsOrigIndex = String(idx);
    });

    var filterInput = container.querySelector(".doxtr-secops-filter-input");
    var countBadge = container.querySelector(".doxtr-secops-count");

    function applyFilter() {
      var q = filterInput ? filterInput.value : "";
      var visible = 0;
      dataTrs.forEach(function (tr) {
        var ok = matchesFilterQuery(tr.textContent || "", q);
        tr.classList.toggle("doxtr-secops-hidden", !ok);
        if (ok) visible++;
      });
      if (countBadge) {
        countBadge.textContent = visible + " of " + dataTrs.length + " rows";
      }
    }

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

  function initAllSecopsTables() {
    if (typeof document === "undefined") return;
    var containers = document.querySelectorAll(".doxtr-secops-container");
    for (var i = 0; i < containers.length; i++) {
      initSecopsContainer(containers[i]);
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
    parseNumeric: parseNumeric,
    parseSeverityRank: parseSeverityRank,
    parseExposureRank: parseExposureRank,
    compareValues: compareValues,
    tokenizeFilterQuery: tokenizeFilterQuery,
    matchesFilterQuery: matchesFilterQuery,
    sortRowRecords: sortRowRecords,
    initAllSecopsTables: initAllSecopsTables,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.__doxtrSecops = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
