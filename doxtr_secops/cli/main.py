"""Standalone Click + Rich CLI for air-gapped Hub-and-Spoke ``doxtr-secops`` workflows."""

from __future__ import annotations

import datetime
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

try:
    import click
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "doxtr-secops CLI dependencies are not installed. "
        "Install with: pip install 'doxtr-secops[cli]'"
    ) from exc

from ..config import SecopsProjectConfig, load_secops_config
from ..cve_cache import OfflineCveCache
from ..engine import (
    build_dataset,
    compute_active_findings,
    compute_summary_metrics,
    compute_target_health,
    compute_top_actions_per_team,
    filter_exposures,
    group_active_findings,
)
from ..loader import load_secops_tables
from ..model import SecopsDataset
from ..periods import build_secops_period_context
from ..storage import slugify
from ..workbook import export_team_workbooks, ingest_workbooks

console = Console()


def _parse_date_opt(raw: Optional[str]) -> Optional[datetime.date]:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return datetime.date.fromisoformat(text)
    except ValueError as exc:
        raise click.BadParameter(f"Expected ISO date YYYY-MM-DD, got {raw!r}.") from exc


def _split_csv_opt(raw: Optional[str]) -> Optional[List[str]]:
    if not raw or not raw.strip():
        return None
    vals = [tok.strip() for tok in raw.split(",") if tok.strip()]
    return vals or None


def load_dataset_from_project_config(
    cfg: SecopsProjectConfig,
    *,
    today: Optional[datetime.date] = None,
    grace_days: Optional[int] = None,
) -> SecopsDataset:
    """Load, resolve calendars, and evaluate a :class:`SecopsDataset` from *cfg*."""
    eff_today = today or (_parse_date_opt(cfg.today) if cfg.today else None) or datetime.date.today()
    eff_grace = grace_days if grace_days is not None else cfg.grace_days

    loaded = load_secops_tables(
        cfg.source or None,
        targets_path=cfg.targets or None,
        items_path=cfg.items or None,
        remediations_path=cfg.remediations or None,
        base_dirs=(cfg.root_dir,),
    )

    resolved_cals: Dict[str, Any] = {}
    for ck, cv in (cfg.period_calendars or {}).items():
        if isinstance(cv, dict) and cv.get("file"):
            copy_cv = dict(cv)
            rf = cfg.resolve_path(str(copy_cv["file"]))
            if rf is not None:
                copy_cv["file"] = str(rf)
            resolved_cals[ck] = copy_cv
        else:
            resolved_cals[ck] = cv

    cal_ns = SimpleNamespace(
        doxtr_period_calendars={},
        doxtr_roadmap_period_calendars={},
        doxtr_secops_period_calendars=resolved_cals,
    )
    p_ctx, p_idx, p_entries = build_secops_period_context(
        cal_ns,
        srcdir=str(cfg.root_dir),
        docdir=".",
        today=eff_today,
    )

    return build_dataset(
        loaded,
        today=eff_today,
        grace_days=eff_grace,
        period_ctx=p_ctx,
        period_index=p_idx,
        period_entries=p_entries,
        taxonomy=cfg.to_taxonomy_config(),
        priority_weights=cfg.priority_weights or None,
    )


def _load_cfg_and_dataset(
    config_path: Optional[Path],
    *,
    today_str: Optional[str] = None,
) -> Tuple[SecopsProjectConfig, SecopsDataset]:
    try:
        cfg = load_secops_config(config_path)
        today = _parse_date_opt(today_str)
        ds = load_dataset_from_project_config(cfg, today=today)
        return cfg, ds
    except click.BadParameter:
        raise
    except Exception as exc:
        console.print(f"[bold red]Configuration/load error:[/] {exc}")
        raise SystemExit(2) from exc


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(package_name="doxtr-secops", prog_name="doxtr-secops")
def cli() -> None:
    """Air-gapped Hub-and-Spoke SecOps vulnerability tracking CLI."""


@cli.command("init")
@click.argument("directory", type=click.Path(path_type=Path), default=Path("."))
@click.option("--with-makefile", is_flag=True, help="Also generate a 3-command container Makefile wrapper.")
@click.option("--force", is_flag=True, help="Overwrite existing scaffold files.")
def cmd_init(directory: Path, with_makefile: bool, force: bool) -> None:
    """Scaffold a Hub-and-Spoke secops repository layout."""
    target = directory.resolve()
    target.mkdir(parents=True, exist_ok=True)

    today_str = datetime.date.today().isoformat()
    files: Dict[str, str] = {
        "secops.toml": (
            "[paths]\n"
            'targets = "catalog/assets.yaml"\n'
            'items = "data/items.csv"\n'
            'remediations = "data/remediations"\n'
            'remediations_dir = "data/remediations"\n'
            'inbox = "inbox"\n'
            'outbox = "outbox"\n'
            'cve_cache = "catalog/cve-cache.json"\n\n'
            "[settings]\n"
            'id_prefix = "SEC"\n'
            "grace_days = 14\n"
            "strict = false\n\n"
            "[calendars]\n"
            'pi = { file = "data/pi_sprints.csv", section = "PI" }\n'
            'sprint = { file = "data/pi_sprints.csv", section = "Sprint" }\n'
        ),
        "catalog/assets.yaml": (
            "value_streams:\n"
            "  - name: Digital Commerce\n"
            "    arts:\n"
            "      - name: Payments ART\n"
            "        teams:\n"
            "          - name: Checkout\n"
            "            targets:\n"
            "              - target_id: checkout-api\n"
            "                target_name: Checkout API\n"
            "                environment: prod\n"
            "                exposure: internet;intranet\n"
            "                criticality: critical (CR0)\n"
            "                data_classification: restricted\n"
            "                auth_boundary: customer_auth\n"
            "                compliance: [PCI-DSS, SOC2]\n"
            "                components:\n"
            '                  envoy: "1.30.1"\n'
            '                  openssl: "3.2.1"\n'
            "              - target_id: checkout-web\n"
            "                target_name: Checkout Web Storefront\n"
            "                environment: prod\n"
            "                exposure: internet\n"
            "                criticality: high (CR1)\n"
            "                data_classification: confidential\n"
            "                auth_boundary: customer_auth\n"
            "                components:\n"
            '                  nginx: "1.25.4"\n'
            "          - name: Ledger\n"
            "            targets:\n"
            "              - target_id: ledger-core\n"
            "                target_name: Ledger Core Service\n"
            "                environment: prod\n"
            "                exposure: intranet\n"
            "                criticality: critical (CR0)\n"
            "                data_classification: restricted\n"
            "                auth_boundary: corp_sso\n"
            "                compliance: [PCI-DSS]\n"
            "                components:\n"
            '                  openssl: "3.2.1"\n'
        ),
        "catalog/cve-cache.json": json.dumps(
            {
                "CVE-2027-0412": {
                    "title": "Envoy HTTP/2 header frame flood",
                    "severity": "critical",
                    "cvss_score": 9.1,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                    "cwe": ["CWE-400"],
                    "kev": True,
                    "epss": 0.88,
                    "exploit_maturity": "active",
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2027-0412",
                }
            },
            indent=2,
        )
        + "\n",
        "data/pi_sprints.csv": (
            "section,name,start,end\n"
            "PI,PI-2027-Q1,2027-01-01,2027-03-31\n"
            "PI,PI-2027-Q2,2027-04-01,2027-06-30\n"
            "Sprint,S27-1,2027-01-04,2027-01-17\n"
            "Sprint,S27-2,2027-01-18,2027-01-31\n"
            "Sprint,S27-3,2027-02-01,2027-02-14\n"
            "Sprint,S27-4,2027-02-15,2027-02-28\n"
        ),
        "data/items.csv": (
            "item_id,item_type,title,severity,affected_components,affected_versions,fixed_version,raised_at,due_date,owner_team,cve_ids,cvss_score,cvss_vector,cwe,kev,epss,exploit_maturity,url,tags\n"
            f"CVE-2027-0412,cve,Envoy HTTP/2 header frame flood,critical,envoy,<1.30.2,1.30.2,{today_str},,,CVE-2027-0412,9.1,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H,CWE-400,true,0.88,active,https://nvd.nist.gov/vuln/detail/CVE-2027-0412,perimeter;http2\n"
            f"SEC-checkout-001,incident,Unauthenticated webhook signature fallback enabled,high,,,,{today_str},,Checkout,,,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N,,false,,active,,payments;incident\n"
            f"RISK-2027-001,risk,Extended TLS session ticket lifetime,medium,openssl,<3.2.2,3.2.2,{today_str},,Ledger,,,,CWE-327,false,,none,,tls;hardening\n"
        ),
        "data/remediations/payments-art/team-checkout.csv": (
            "item_id,target_id,component,status,current_version,remediation_type,compensating_control,reachability,reported_by,started_at,resolved_at,planned_pi,planned_sprint,planned_date,ticket,notes\n"
            f"SEC-checkout-001,checkout-api,,in_progress,,workaround,partial,verified,Checkout,{today_str},,PI-2027-Q1,S27-4,,PAY-104,Enforcing strict HMAC verification\n"
        ),
        "data/remediations/payments-art/team-ledger.csv": (
            "item_id,target_id,component,status,current_version,remediation_type,compensating_control,reachability,reported_by,started_at,resolved_at,planned_pi,planned_sprint,planned_date,ticket,notes\n"
            "RISK-2027-001,ledger-core,openssl,in_progress,3.2.1,config_mitigation,partial,assumed,Ledger,,,PI-2027-Q1,S27-4,,LDG-22,Scheduled with quarterly base image\n"
        ),
        "inbox/.gitkeep": "",
        "outbox/.gitkeep": "",
        ".gitignore": "inbox/*.xlsx\ninbox/*.xlsm\ninbox/*.ods\n!inbox/.gitkeep\noutbox/\nbuild/\n",
        "docs/conf.py": (
            'project = "Security Posture Portal"\n'
            'extensions = ["doxtr_secops"]\n'
            'doxtr_secops_config = "../secops.toml"\n'
        ),
        "docs/index.rst": (
            "Security Posture & Triage Portal\n"
            "================================\n\n"
            "Tracking :secops:`metric:total` exposures (:secops:`metric:open_count` open, "
            ":secops:`metric:active_incident_open_count` active incidents, "
            ":secops:`metric:immediate_open_count` open P0).\n\n"
            ".. secops-filter-bar:: Interactive SAFe Scope Filters\n"
            "   :facets: vs,art,team,target,priority,state,pi\n\n"
            ".. secops-app-health:: Application Health Summary\n\n"
            ".. secops-top-actions:: What Each Team Must Do First\n"
            "   :top-n: 3\n\n"
            ".. secops-summary:: Executive Security Scorecard\n"
            "   :group-by: team\n\n"
            ".. secops-table:: Full Findings Queue\n"
            "   :columns: Value Stream,ART,Team,Priority,Score,Item,Target,Signals,Status,Planned / Due,Ticket\n"
        ),
    }
    if with_makefile:
        files["Makefile"] = (
            "SECOPS_IMAGE ?= doxtr/reactor:latest\n"
            "ART ?=\n\n"
            ".PHONY: secops-export secops-ingest secops-tui secops-validate secops-build\n\n"
            "secops-export:\n"
            '\tdocker run --rm -v "$(CURDIR):/workspace" -w /workspace $(SECOPS_IMAGE) \\\n'
            '\t  doxtr-secops export-xlsx $(if $(ART),--art "$(ART)",--all) --out ./outbox\n\n'
            "secops-ingest:\n"
            '\tdocker run --rm -v "$(CURDIR):/workspace" -w /workspace $(SECOPS_IMAGE) \\\n'
            "\t  doxtr-secops ingest ./inbox\n\n"
            "secops-tui:\n"
            '\tdocker run --rm -it -v "$(CURDIR):/workspace" -w /workspace $(SECOPS_IMAGE) \\\n'
            "\t  doxtr-secops tui\n\n"
            "secops-validate:\n"
            '\tdocker run --rm -v "$(CURDIR):/workspace" -w /workspace $(SECOPS_IMAGE) \\\n'
            "\t  doxtr-secops validate --strict\n\n"
            "secops-build:\n"
            '\tdocker run --rm -v "$(CURDIR):/workspace" -w /workspace $(SECOPS_IMAGE) \\\n'
            "\t  sphinx-build -b html docs build/html\n"
        )

    created: List[str] = []
    skipped: List[str] = []
    for rel, content in files.items():
        fp = target / rel
        if fp.exists() and not force:
            skipped.append(rel)
            continue
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
        created.append(rel)

    console.print(Panel.fit(f"[bold green]Initialized SecOps Hub-and-Spoke workspace:[/] {target}", border_style="green"))
    console.print(f"Created {len(created)} files" + (f" (skipped {len(skipped)} existing; pass --force to overwrite)." if skipped else "."))


@cli.command("export-xlsx")
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None, help="Path to secops.toml.")
@click.option("--vs", "vs_opt", default=None, help="Comma-separated Value Stream filter.")
@click.option("--art", "art_opt", default=None, help="Comma-separated ART filter.")
@click.option("--team", "team_opt", default=None, help="Comma-separated Team filter.")
@click.option("--all", "export_all", is_flag=True, help="Export workbooks for all teams in catalog.")
@click.option("--out", "out_dir", type=click.Path(path_type=Path), default=None, help="Output directory (defaults to secops.toml outbox).")
@click.option("--include-closed", is_flag=True, help="Include closed remediations in exported sheets.")
@click.option("--today", "today_str", default=None, help="Override snapshot date YYYY-MM-DD.")
def cmd_export_xlsx(
    config_path: Optional[Path],
    vs_opt: Optional[str],
    art_opt: Optional[str],
    team_opt: Optional[str],
    export_all: bool,
    out_dir: Optional[Path],
    include_closed: bool,
    today_str: Optional[str],
) -> None:
    """Generate scoped per-team ``.xlsx`` action queues for offline editing."""
    cfg, ds = _load_cfg_and_dataset(config_path, today_str=today_str)
    dest = out_dir.resolve() if out_dir is not None else cfg.outbox_dir_path

    teams = None if export_all else _split_csv_opt(team_opt)
    arts = None if export_all else _split_csv_opt(art_opt)
    vss = None if export_all else _split_csv_opt(vs_opt)

    exported = export_team_workbooks(
        ds,
        out_dir=dest,
        teams=teams,
        arts=arts,
        value_streams=vss,
        include_closed=include_closed,
        priority_weights=cfg.priority_weights or None,
        today=ds.today,
    )
    if not exported:
        console.print("[yellow]No teams matched the selected scope; nothing exported.[/]")
        return

    tbl = Table(title=f"Exported Team Workbooks ({len(exported)})")
    tbl.add_column("ART", style="cyan")
    tbl.add_column("Team", style="bold")
    tbl.add_column("Targets", justify="right")
    tbl.add_column("Rows", justify="right")
    tbl.add_column("Open", justify="right")
    tbl.add_column("Workbook Path")
    for item in exported:
        tbl.add_row(item.art or "-", item.team or "Unassigned", str(item.target_count), str(item.total_rows), str(item.open_count), str(item.path))
    console.print(tbl)


@cli.command("ingest")
@click.argument("path", type=click.Path(path_type=Path), required=False, default=None)
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None, help="Path to secops.toml.")
@click.option("--dry-run", is_flag=True, help="Validate and preview changes without modifying CSV files.")
@click.option("--force", is_flag=True, help="Overwrite rows that changed in Git after workbook export.")
@click.option("--allow-cross-team", is_flag=True, help="Allow editing targets owned by other teams.")
@click.option("--archive", "archive_dir", type=click.Path(path_type=Path), default=None, help="Move cleanly ingested workbooks to this archive directory.")
@click.option("--cve-cache", "cve_cache_path", type=click.Path(path_type=Path), default=None, help="Optional offline JSON/CSV CVE metadata cache.")
@click.option("--today", "today_str", default=None, help="Override snapshot date YYYY-MM-DD.")
def cmd_ingest(
    path: Optional[Path],
    config_path: Optional[Path],
    dry_run: bool,
    force: bool,
    allow_cross_team: bool,
    archive_dir: Optional[Path],
    cve_cache_path: Optional[Path],
    today_str: Optional[str],
) -> None:
    """Validate and merge returned team ``.xlsx``/``.ods`` files into canonical CSVs."""
    cfg, ds = _load_cfg_and_dataset(config_path, today_str=today_str)
    src_path = path.resolve() if path is not None else cfg.inbox_dir_path
    if not src_path.exists():
        console.print(f"[bold red]Ingest source not found:[/] {src_path}")
        raise SystemExit(2)

    cache_p = cve_cache_path.resolve() if cve_cache_path is not None else cfg.cve_cache_path
    cve_cache = OfflineCveCache.from_file(cache_p) if cache_p is not None and cache_p.is_file() else None

    report = ingest_workbooks(
        src_path,
        config=cfg,
        dataset=ds,
        today=ds.today,
        dry_run=dry_run,
        force=force,
        allow_cross_team=allow_cross_team,
        archive_dir=archive_dir.resolve() if archive_dir is not None else None,
        cve_cache=cve_cache,
    )

    for w in report.warnings:
        console.print(f"[yellow]Warning:[/] {w}")

    if report.errors:
        err_tbl = Table(title="Ingest Validation Errors", border_style="red")
        err_tbl.add_column("File")
        err_tbl.add_column("Sheet")
        err_tbl.add_column("Row", justify="right")
        err_tbl.add_column("Column")
        err_tbl.add_column("Error")
        for err in report.errors:
            err_tbl.add_row(err.file, err.sheet, str(err.row_number), err.column or "-", err.message)
        console.print(err_tbl)

    if report.conflicts:
        conf_tbl = Table(title="Stale Row Conflicts", border_style="yellow")
        conf_tbl.add_column("File")
        conf_tbl.add_column("Row", justify="right")
        conf_tbl.add_column("Key")
        conf_tbl.add_column("Conflict")
        for c in report.conflicts:
            conf_tbl.add_row(c.file, str(c.row_number), str(c.key), c.message)
        console.print(conf_tbl)

    if report.changes:
        ch_tbl = Table(title=f"{'Dry-Run ' if dry_run else ''}Changes ({len(report.changes)})")
        ch_tbl.add_column("Kind", style="cyan")
        ch_tbl.add_column("Team")
        ch_tbl.add_column("Item ID", style="bold")
        ch_tbl.add_column("Target ID")
        ch_tbl.add_column("Status")
        ch_tbl.add_column("Detail")
        for ch in report.changes:
            ch_tbl.add_row(ch.kind, ch.team, ch.item_id, ch.target_id, ch.status, ch.detail)
        console.print(ch_tbl)

    summary_msg = (
        f"Files: {len(report.files_processed)} | Added: {report.added_remediations} | "
        f"Updated: {report.updated_remediations} | New Findings: {report.new_items} | "
        f"Unchanged: {report.unchanged_rows} | Conflicts: {len(report.conflicts)} | "
        f"Errors: {len(report.errors)}"
    )
    console.print(Panel.fit(summary_msg, title="Ingest Summary" + (" (Dry Run)" if dry_run else ""), border_style="green" if report.ok else "red"))
    if report.written_files:
        for wf in report.written_files:
            console.print(f"[green]Wrote:[/] {wf}")
    if not report.ok:
        raise SystemExit(1)


@cli.command("validate")
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None, help="Path to secops.toml.")
@click.option("--strict", is_flag=True, help="Fail on any warning as well as error.")
@click.option("--fail-on", "fail_on_opt", default=None, help="Comma-separated validation issue codes to treat as blocking.")
@click.option("--today", "today_str", default=None, help="Override snapshot date YYYY-MM-DD.")
@click.option("--json", "as_json", is_flag=True, help="Emit validation results as JSON.")
def cmd_validate(
    config_path: Optional[Path],
    strict: bool,
    fail_on_opt: Optional[str],
    today_str: Optional[str],
    as_json: bool,
) -> None:
    """Validate targets, items, remediations, and SLA/period calendars offline."""
    cfg, ds = _load_cfg_and_dataset(config_path, today_str=today_str)
    eff_strict = bool(strict or cfg.strict)
    fail_codes = set(_split_csv_opt(fail_on_opt) or ()) | set(cfg.fail_on)
    blocking = [
        i
        for i in ds.issues
        if i.severity != "info" and (eff_strict or i.severity == "error" or i.code in fail_codes)
    ]

    if as_json:
        payload = {
            "ok": not blocking,
            "targets": len(ds.targets),
            "items": len(ds.items),
            "exposures": len(ds.exposures),
            "issue_count": len(ds.issues),
            "blocking_count": len(blocking),
            "issues": [
                {
                    "severity": i.severity,
                    "code": i.code,
                    "message": i.message,
                    "location": i.format_location(),
                    "item_id": i.item_id,
                    "target_id": i.target_id,
                }
                for i in ds.issues
            ],
        }
        click.echo(json.dumps(payload, indent=2))
    else:
        if ds.issues:
            tbl = Table(title=f"Validation Issues ({len(ds.issues)})")
            tbl.add_column("Severity")
            tbl.add_column("Code", style="cyan")
            tbl.add_column("Location")
            tbl.add_column("Message")
            for i in ds.issues:
                sev_style = "red" if i.severity == "error" else ("yellow" if i.severity == "warning" else "dim")
                tbl.add_row(f"[{sev_style}]{i.severity}[/{sev_style}]", i.code, i.format_location(), i.message)
            console.print(tbl)
        else:
            console.print("[bold green]All SecOps checks passed with zero issues.[/]")

    if blocking:
        raise SystemExit(1)


@cli.command("status")
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None, help="Path to secops.toml.")
@click.option("--vs", "vs_opt", default=None, help="Filter by Value Stream.")
@click.option("--art", "art_opt", default=None, help="Filter by ART.")
@click.option("--team", "team_opt", default=None, help="Filter by Team.")
@click.option("--top-n", default=3, show_default=True, type=int, help="Top-N open items per team.")
@click.option("--group-by", "group_by_opt", default="type-kev", show_default=True, help="Group active findings by (type-kev, type, kev, priority, severity, status, pi, none).")
@click.option("--today", "today_str", default=None, help="Override snapshot date YYYY-MM-DD.")
def cmd_status(
    config_path: Optional[Path],
    vs_opt: Optional[str],
    art_opt: Optional[str],
    team_opt: Optional[str],
    top_n: int,
    group_by_opt: str,
    today_str: Optional[str],
) -> None:
    """Display executive KPIs, Application Health, and Top-N team priorities."""
    cfg, ds = _load_cfg_and_dataset(config_path, today_str=today_str)
    flt = {"value-stream": vs_opt, "art": art_opt, "team": team_opt}
    exps = filter_exposures(ds.exposures, flt, taxonomy=ds.taxonomy)
    metrics = compute_summary_metrics(exps, group_by="team", taxonomy=ds.taxonomy)
    ov = metrics.overall

    console.print(
        Panel.fit(
            f"Total: [bold]{ov.total}[/] | Open: [yellow]{ov.open_count}[/] | Closed: [green]{ov.closed_count}[/] | "
            f"Active Incidents: [red]{ov.active_incident_open_count}[/] | Open P0: [red]{ov.immediate_open_count}[/] | "
            f"Overdue: [red]{ov.overdue_count}[/] | Internet Open: {ov.internet_open_count}",
            title=f"SecOps Posture ({ds.today.isoformat()})",
            border_style="blue",
        )
    )

    # Match targets to scope for clean targets display
    vs_set = {x.lower() for x in (_split_csv_opt(vs_opt) or ())}
    art_set = {x.lower() for x in (_split_csv_opt(art_opt) or ())} | {slugify(x) for x in (_split_csv_opt(art_opt) or ())}
    team_set = {x.lower() for x in (_split_csv_opt(team_opt) or ())}
    scoped_targets = [
        tg
        for tg in ds.targets.values()
        if (not vs_set or tg.value_stream.lower() in vs_set)
        and (not art_set or tg.art.lower() in art_set or slugify(tg.art) in art_set)
        and (not team_set or tg.team.lower() in team_set)
    ]

    health = compute_target_health(exps, targets=scoped_targets, taxonomy=ds.taxonomy)
    if health:
        htbl = Table(title="Application Health Summary")
        htbl.add_column("Target", style="bold")
        htbl.add_column("Team")
        htbl.add_column("Score", justify="right")
        htbl.add_column("Open", justify="right")
        htbl.add_column("Posture")
        for h in health:
            htbl.add_row(f"{h.target_name} ({h.target_id})", h.team, str(h.max_score), str(h.open_count), h.posture_summary)
        console.print(htbl)

    top_groups = compute_top_actions_per_team(exps, top_n=top_n, group_by="team", taxonomy=ds.taxonomy)
    if top_groups:
        ttbl = Table(title=f"What Each Team Must Do First (Top {top_n})")
        ttbl.add_column("Team", style="cyan")
        ttbl.add_column("#", justify="right")
        ttbl.add_column("Priority")
        ttbl.add_column("Score", justify="right")
        ttbl.add_column("Item", style="bold")
        ttbl.add_column("Target")
        ttbl.add_column("Status")
        for t_name, items in top_groups:
            for r_i, e in enumerate(items, start=1):
                ttbl.add_row(t_name, f"#{r_i}", e.priority_label, str(e.priority_score), f"{e.item.item_id}: {e.item.title}", e.target.target_name, e.status)
        console.print(ttbl)

    active_findings = compute_active_findings(exps, state_filter="open", taxonomy=ds.taxonomy)
    if active_findings:
        grouped_findings = group_active_findings(active_findings, group_by=group_by_opt)
        ftbl = Table(title=f"Active Security Findings (grouped by {group_by_opt})")
        ftbl.add_column("Group", style="cyan", no_wrap=True)
        ftbl.add_column("Finding", style="bold")
        ftbl.add_column("Severity")
        ftbl.add_column("Priority / Score")
        ftbl.add_column("Work Status")
        ftbl.add_column("Progress")
        ftbl.add_column("Teams")
        ftbl.add_column("Planned / Due")
        for grp_lbl, grp_items in grouped_findings:
            for af in grp_items:
                finding_lbl = (
                    f"{af.item.item_id}: {af.item.title}"
                    if af.item.title and af.item.title != af.item.item_id
                    else af.item.item_id
                )
                work_lbl = (
                    "IN PROGRESS"
                    if af.work_state == "in_progress"
                    else ("UNPATCHED" if af.work_state == "unpatched" else "CLOSED")
                )
                prog_lbl = f"{af.closed_count}/{af.total_targets} closed ({af.open_count} open)"
                teams_lbl = ", ".join(af.open_teams) if af.open_teams else (af.item.owner_team or "-")
                due_lbl = af.earliest_due.isoformat() if af.earliest_due is not None else "-"
                plan_due_lbl = f"{af.planned_summary} / {due_lbl}"
                ftbl.add_row(
                    grp_lbl,
                    finding_lbl,
                    af.item.severity.upper(),
                    f"{af.max_priority_label} ({af.max_score})",
                    work_lbl,
                    prog_lbl,
                    teams_lbl,
                    plan_due_lbl,
                )
        console.print(ftbl)


@cli.command("tui")
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None, help="Path to secops.toml.")
@click.option("--vs", "vs_opt", default="", help="Initial Value Stream filter.")
@click.option("--art", "art_opt", default="", help="Initial ART filter.")
@click.option("--team", "team_opt", default="", help="Initial Team filter.")
@click.option("--today", "today_str", default=None, help="Override snapshot date YYYY-MM-DD.")
def cmd_tui(
    config_path: Optional[Path],
    vs_opt: str,
    art_opt: str,
    team_opt: str,
    today_str: Optional[str],
) -> None:
    """Launch the interactive terminal UI inside the container or host shell."""
    try:
        from ..tui import SecopsTuiApp
    except ImportError as exc:  # pragma: no cover
        console.print("[bold red]Textual is not installed.[/] Install with: pip install 'doxtr-secops[tui]'")
        raise SystemExit(2) from exc

    cfg, _ = _load_cfg_and_dataset(config_path, today_str=today_str)
    app = SecopsTuiApp(
        cfg,
        vs_filter=vs_opt,
        art_filter=art_opt,
        team_filter=team_opt,
        today=_parse_date_opt(today_str),
    )
    app.run()


def main(argv: Optional[List[str]] = None) -> int:
    """Console script entry point for ``doxtr-secops``."""
    try:
        cli.main(args=argv, prog_name="doxtr-secops", standalone_mode=True)
        return 0
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
