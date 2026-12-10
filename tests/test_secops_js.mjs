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

test("compareValues sorts SSVC P0-P3, CR0-CR3, RL0-RL3, and exposure strings", () => {
  assert.ok(secops.compareValues("immediate (P0)", "urgent (P1)", "desc") < 0);
  assert.ok(secops.compareValues("urgent (P1)", "defer (P3)", "desc") < 0);
  assert.ok(secops.compareValues("critical (CR0)", "medium (CR2)", "desc") < 0);
  assert.ok(secops.compareValues("Tier 0 (RL0)", "Tier 2 (RL2)", "desc") < 0);
  assert.ok(secops.compareValues("internet, intranet [BRIDGE]", "internet", "desc") < 0);
  assert.ok(secops.compareValues("internet", "intranet", "desc") < 0);
});

test("matchesFacetSelection and computeFacetOptions cascade SAFe facets and counts", () => {
  const rows = [
    { vs: "Commerce", art: "Payments", team: "Checkout", target: "Checkout API", priority: "immediate (P0)", state: "open", pi: "PI-2027-Q1" },
    { vs: "Commerce", art: "Payments", team: "Ledger", target: "Ledger Core", priority: "urgent (P1)", state: "open", pi: "PI-2027-Q1" },
    { vs: "Commerce", art: "Identity", team: "Auth", target: "IdP", priority: "scheduled (P2)", state: "closed", pi: "PI-2026-Q4" },
    { vs: "Platform", art: "Core", team: "Edge", target: "Gateway", priority: "immediate (P0)", state: "open", pi: "PI-2027-Q1" },
  ];

  assert.equal(secops.matchesFacetSelection(rows[0], {}), true);
  assert.equal(secops.matchesFacetSelection(rows[0], { vs: ["Commerce"], art: ["Payments"] }), true);
  assert.equal(secops.matchesFacetSelection(rows[1], { team: ["Checkout", "Ledger"] }), true);
  assert.equal(secops.matchesFacetSelection(rows[2], { vs: ["Commerce"], state: ["open"] }), false);

  const optsCommerce = secops.computeFacetOptions(rows, { vs: ["Commerce"] }, ["vs", "art", "team", "state"]);
  assert.deepEqual(optsCommerce.art.map((o) => [o.value, o.count]), [["Identity", 1], ["Payments", 2]]);
  assert.deepEqual(optsCommerce.team.map((o) => o.value), ["Auth", "Checkout", "Ledger"]);

  const optsPayments = secops.computeFacetOptions(rows, { vs: ["Commerce"], art: ["Payments"] }, ["vs", "art", "team", "state"]);
  assert.deepEqual(optsPayments.team.map((o) => [o.value, o.count]), [["Checkout", 1], ["Ledger", 1]]);
  assert.deepEqual(optsPayments.state.map((o) => [o.value, o.count]), [["open", 2]]);
});
