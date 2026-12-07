# doxtr-secops

Multi-team security advisory, CVE, bug bounty, risk, and incident remediation tracker extension for Sphinx, integrated with `doxtr-data-core`, `doxtr-roadmap`, `doxtr-theme-core`, and `doxtr-xlink`.

## Features

- **Unified Finding Types**: Tracks `cve`, `advisory`, `bug_bounty`, `risk`, and `incident` findings against targets and rebranded internal products.
- **Multi-Angle Network Exposure & Bridge Detection**: Mandatory `targets.exposure` supports multi-value network zones (`internet`, `partner`, `dmz`, `intranet`, `isolated`) such as `internet;intranet` (automatically flagged with `[BRIDGE]`) and optional component-scoped zones (`internet:envoy;intranet:postgres`).
- **SSVC + P0–P3 Risk-Based Prioritization**: Computes a `0–100` `priority_score`, SSVC/P0–P3 tier (`immediate (P0)`, `urgent (P1)`, `scheduled (P2)`, `defer (P3)`), and explainable `priority_reasons` from finding severity, CVSS/EPSS/KEV/vector (`AV:N/PR:N/UI:N`), `exploit_maturity`, `exposure` + bridge bonus, `environment`, `criticality` (`critical (CR0)`–`low (CR3)`), `data_classification`, `auth_boundary`, `compliance`, `compensating_control`, and `reachability`. Default table sorting elevates open internet-facing and highest-priority exposures first.
- **Customizable Classification Tables**: Override labels, input aliases, weights, and score thresholds in `conf.py` via `doxtr_secops_criticality_map`, `doxtr_secops_environment_map`, `doxtr_secops_data_classification_map`, `doxtr_secops_priority_map`, and `doxtr_secops_priority_weights`.
- **CVE & Offline Metadata Support**: First-class `cve` item type, optional `cve_ids`, `cvss_score`, `cvss_vector`, `cwe`, `kev`, `epss`, and `exploit_maturity` metadata, and offline CVE linking via `doxtr-xlink` or configurable URL templates (defaulting to NVD).
- **Spreadsheet Backends**: Loads `targets`, `items`, and `remediations` from a directory of CSV/TSV files, a single `.xlsx` / `.xlsm` / `.ods` / `.fods` workbook, or explicit mixed file overrides.
- **Automated Exposure Synthesis**: Evaluates `affected_components` and `affected_versions` (PEP-440/SemVer comparator ranges and natural-version fallbacks) against `targets.components` and synthesizes implied open (`unpatched`) rows when no remediation entry exists.
- **doxtr-roadmap PI/Sprint Integration**: Resolves `planned_pi`, `planned_sprint`, and `planned_date` against shared `doxtr_period_calendars` / `doxtr_roadmap_period_calendars` / `doxtr_secops_period_calendars` and renders PlantUML Gantt timelines (`doxtr-roadmap`) or native inline SVG timelines.
- **Secops Directives & Inline Role**:
  - `.. secops-view::` (unified view with `:view: table | matrix | summary | timeline`)
  - `.. secops-table::`, `.. secops-matrix::`, `.. secops-summary::`, `.. secops-timeline::`
  - `:secops:` inline role for live metrics (including `metric:internet_open_count` and `metric:immediate_open_count`) or item/target references
- **Build-Time Guardrails**: Detects missing mandatory target columns/values (`exposure`, `criticality`, `environment`, `team`), invalid taxonomy/enum values, broken foreign keys, duplicate remediation keys, invalid/inconsistent lifecycle dates, overdue open items, and unplanned open items past grace period (with `:strict:` / `doxtr_secops_strict` CI mode).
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

# Optional: remap criticality / environment / data classification labels & aliases
doxtr_secops_criticality_map = {
    "critical": "critical (RL0)",
    "high": "high (RL1)",
    "medium": "medium (RL2)",
    "low": "low (RL3)",
}
```

Then embed live security views in any `.rst` page:

```rst
.. secops-summary:: Organization Security Posture
   :group-by: priority

.. secops-view:: Internet-Facing Open Triage Queue
   :state: open
   :exposure: internet
   :view: table

.. secops-timeline:: Remediation Roadmap
   :group-by: pi
```
