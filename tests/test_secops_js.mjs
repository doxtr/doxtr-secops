import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const secops = require("../doxtr_secops/static/secops.js");

test("tokenizeFilterQuery and matchesFilterQuery support ! negation and quotes", () => {
  assert.equal(secops.matchesFilterQuery("CVE-2026-0100 Customer Gateway CRITICAL", "gateway critical"), true);
  assert.equal(secops.matchesFilterQuery("CVE-2026-0100 Homelab Proxy LOW", "proxy !homelab"), false);
  assert.equal(secops.matchesFilterQuery("CVE-2026-0100 Edge Routing PROD", '"edge routing" !homelab'), true);
});

test("compareValues sorts severity levels, ISO dates, numbers, and keeps blanks last", () => {
  assert.ok(secops.compareValues("CRITICAL", "HIGH", "asc") > 0);
  assert.ok(secops.compareValues("CRITICAL", "LOW", "desc") < 0);
  assert.ok(secops.compareValues("2026-09-01", "2026-10-01", "asc") < 0);
  assert.ok(secops.compareValues("5", "20", "asc") < 0);
  assert.ok(secops.compareValues("-", "10", "asc") > 0);
});

test("sortRowRecords sorts deterministically and restores original order", () => {
  const rows = [
    { origIndex: 0, cells: ["Item B", "LOW", "15"] },
    { origIndex: 1, cells: ["Item A", "CRITICAL", "4"] },
    { origIndex: 2, cells: ["Item C", "HIGH", "9"] },
  ];
  const bySevDesc = secops.sortRowRecords(rows, 1, "desc");
  assert.deepEqual(bySevDesc.map((r) => r.cells[0]), ["Item A", "Item C", "Item B"]);

  const byTtfAsc = secops.sortRowRecords(rows, 2, "asc");
  assert.deepEqual(byTtfAsc.map((r) => r.cells[0]), ["Item A", "Item C", "Item B"]);

  const reset = secops.sortRowRecords(byTtfAsc, 2, "none");
  assert.deepEqual(reset.map((r) => r.cells[0]), ["Item B", "Item A", "Item C"]);
});
