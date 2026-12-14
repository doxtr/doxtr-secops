# doxtr-secops

Air-gapped Hub-and-Spoke security advisory, CVE, bug bounty, risk, and incident remediation tracker for Sphinx + container CLI/TUI, integrated with `doxtr-data-core`, `doxtr-roadmap`, `doxtr-theme-core`, and `doxtr-xlink`.

## Hub-and-Spoke Container Workflow

Non-Git teams edit scoped `team-<name>.xlsx` workbooks offline (4 green columns + optional collapsible triage controls + `New Findings` tab), while Security Champions, ART Security Architects, and Value Stream Leads run `doxtr-secops` inside a container (`doxtr/reactor` or `docker/Dockerfile.cli`) over a bind-mounted repository:

```text
secops-repo/
├── secops.toml                 # Shared paths, PI/sprint calendars, taxonomies & weights
├── catalog/
│   ├── assets.yaml             # SAFe Value Stream -> ART -> Team -> Target catalog
│   └── cve-cache.json          # Optional offline CVE enrichment lookup
├── data/
│   ├── items.csv               # Shared CVEs, advisories, incidents, risks
│   ├── pi_sprints.csv          # Shared doxtr-roadmap PI & Sprint calendar
│   └── remediations/<art>/team-<slug>.csv   # Git-diffable sharded team records
├── inbox/                      # Untracked drop-zone for returned .xlsx files
├── outbox/                     # Generated scoped team .xlsx files
└── docs/                       # Sphinx portal (conf.py, index.rst)
```

### Day-in-the-Life CLI & TUI Commands

```bash
# Scaffold a new Hub-and-Spoke repository (with optional 3-command Makefile)
doxtr-secops init ./secops-repo --with-makefile

# Export scoped team .xlsx templates (includes implied exposures & live Excel formulas)
doxtr-secops export-xlsx --art Payments-ART --out ./outbox

# Validate and merge returned .xlsx/.ods files from inbox/ into sharded CSVs
doxtr-secops ingest ./inbox --dry-run
doxtr-secops ingest ./inbox --archive ./inbox/processed

# Launch interactive Textual TUI inside container (docker run --rm -it ...)
doxtr-secops tui --team Checkout

# Offline validation & terminal posture roll-up
doxtr-secops validate --strict
doxtr-secops status --top-n 3 --group-by type-kev
```

## Features

- **SAFe Hierarchy & YAML Asset Catalog**: Optional `value_stream` and `art` dimensions via `catalog/assets.yaml` (hierarchical or flat) or CSV/XLSX/ODS `targets`.
- **Multi-Angle Network Exposure & Bridge Detection**: Mandatory `targets.exposure` supports multi-value zones (`internet`, `partner`, `dmz`, `intranet`, `isolated`) such as `internet;intranet` (`[BRIDGE]`) and component-scoped zones (`internet:envoy;intranet:postgres`).
- **SSVC + P0–P3 Risk-Based Prioritization**: Computes a `0–100` `priority_score`, SSVC/P0–P3 tier (`immediate (P0)`–`defer (P3)`), and explainable `priority_reasons` incorporating severity, CVSS/EPSS/KEV, `exploit_maturity`, `exposure` + bridge, `environment`, `criticality`, `data_classification`, `auth_boundary`, `compliance`, **Active Incident (+15)**, **SLA Breach (+10)**, `compensating_control`, and `reachability`.
- **Offline-First Sphinx Directives & Inline Role**:
  - `.. secops-active-findings::`: Finding-centric active work dashboard showing which CVEs, Security Advisories (`secadv`), Risks, Bug Bounties, and Incidents are currently being worked on, grouped by `Type + KEV` (`type-kev`), `type`, `kev`, `priority`, `severity`, `status`, or `pi` with live client-side switching and progress bars.
  - `.. secops-filter-bar::`: Self-contained `file://`-compatible cascading SAFe pill filter bar (`Value Stream → ART → Team → Target → Category → KEV → Priority → Severity → Work Status → State → PI/Sprint`).
  - `.. secops-app-health::`: Side-by-side Application Health Summary Strip across HTML, LaTeX/PDF (TikZ), EPUB3, and Confluence.
  - `.. secops-top-actions::`: "What Each Team Must Do First" top-N roll-up matrix ordered worst-first.
  - `.. secops-view::`, `.. secops-table::`, `.. secops-matrix::`, `.. secops-summary::`, `.. secops-timeline::`, and `:secops:` inline metrics/links.
- **Zero External CDN Dependencies**: All HTML sorting, filtering, charts, and SAFe facet pills run 100% offline from `file://`.
- **Scoped `.xlsx` Round-Trip Guardrails**: Live Excel/LibreOffice formulas matching Python scoring, soft sheet protection, read-only tamper detection, stale-row conflict checks, deterministic `SEC-<team>-NNN` IDs, and offline `Impact × Exploitability` triage on `New Findings`.

## Installation

```bash
pip install "doxtr-secops[all]"   # includes CLI, Textual TUI, and doxtr-roadmap
```
