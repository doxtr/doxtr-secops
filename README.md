# doxtr-secops

Multi-team security advisory, CVE, bug bounty, risk, and incident remediation tracker extension for Sphinx, integrated with `doxtr-data-core`, `doxtr-roadmap`, `doxtr-theme-core`, and `doxtr-xlink`.

## Features

- **Unified Finding Types**: Tracks `cve`, `advisory`, `bug_bounty`, `risk`, and `incident` findings against targets and rebranded internal products.
- **CVE & Offline Metadata Support**: First-class `cve` item type, optional `cve_ids`, `cvss_score`, `cvss_vector`, `cwe`, `kev`, and `epss` metadata, and offline CVE linking via `doxtr-xlink` or configurable URL templates (defaulting to NVD).
- **Spreadsheet Backends**: Loads `targets`, `items`, and `remediations` from a directory of CSV/TSV files, a single `.xlsx` / `.xlsm` / `.ods` / `.fods` workbook, or explicit mixed file overrides.
- **Automated Exposure Synthesis**: Evaluates `affected_components` and `affected_versions` (PEP-440/SemVer comparator ranges and natural-version fallbacks) against `targets.components` and synthesizes implied open (`unpatched`) rows when no remediation entry exists.
- **doxtr-roadmap PI/Sprint Integration**: Resolves `planned_pi`, `planned_sprint`, and `planned_date` against shared `doxtr_period_calendars` / `doxtr_roadmap_period_calendars` / `doxtr_secops_period_calendars` and renders PlantUML Gantt timelines (`doxtr-roadmap`) or native inline SVG timelines.
- **Secops Directives & Inline Role**:
  - `.. secops-view::` (unified view with `:view: table | matrix | summary | timeline`)
  - `.. secops-table::`, `.. secops-matrix::`, `.. secops-summary::`, `.. secops-timeline::`
  - `:secops:` inline role for live metrics or item/target references
- **Build-Time Guardrails**: Detects broken foreign keys, duplicate remediation keys, invalid statuses/dates, inconsistent lifecycle dates, overdue open items, and unplanned open items past grace period (with `:strict:` / `doxtr_secops_strict` CI mode).
- **Full Doxtr Builder Matrix**: HTML (interactive sort/filter + light/dark `doxtr-theme-core`), LaTeX/PDF (`doxtr-pdf-layout-core`), EPUB (strict XHTML5 + `doxtr-epub-layout-core`), and Confluence (`sphinxcontrib-confluencebuilder`).

## Quickstart

Add `doxtr_secops` to `extensions` in `conf.py`:

```python
extensions = [
    "doxtr_secops",
    "doxtr_roadmap",  # optional for PlantUML timeline rendering
]

doxtr_secops_source = "data/secops"  # directory of CSVs or path to .xlsx/.ods workbook
doxtr_period_calendars = {
    "current-pi": {"file": "data/pi_sprints.csv", "section": "PI"},
}
```

Then embed live security views in any `.rst` page:

```rst
.. secops-summary:: Organization Security Posture
   :group-by: team

.. secops-view:: Open Critical & High Exposures
   :state: open
   :severity: critical,high
   :view: table

.. secops-timeline:: Remediation Roadmap
   :group-by: pi
```
