"""Textual TUI for air-gapped Champions & Security Architects inside ``doxtr-secops``."""

from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Header, Input, Label, Select, Static

from ..cli.main import load_dataset_from_project_config
from ..config import SecopsProjectConfig
from ..cve_cache import EXPLOITABILITY_LEVELS, IMPACT_LEVELS, OfflineCveCache, map_impact_exploitability
from ..engine import compute_target_health, filter_exposures, sort_exposures
from ..model import ALL_STATUSES, CVE_ID_RE, ITEM_TYPES, ItemRecord, RemediationRecord, ResolvedExposure, SecopsDataset
from ..scoring import compute_priority
from ..storage import (
    apply_lifecycle_timestamps,
    next_deterministic_item_id,
    parse_planned_pi_sprint,
    save_team_remediations,
    slugify,
    upsert_new_finding,
)
from ..taxonomy import COMPENSATING_CONTROLS, REACHABILITIES
from ..workbook import export_team_workbooks


def _sel_value(widget: Select[str], default: str = "") -> str:
    val = widget.value
    if val is Select.NULL or val is None:
        return default
    return str(val)


class TriageModal(ModalScreen[Optional[Dict[str, Any]]]):
    """Modal dialog for editing remediation status, sprint, ticket, controls, and notes."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
        Binding("ctrl+s", "save", "Save"),
    ]

    DEFAULT_CSS = """
    TriageModal {
        align: center middle;
    }
    #triage-dialog {
        width: 76;
        height: auto;
        max-height: 22;
        border: thick $primary;
        background: $surface;
        padding: 0 1;
    }
    .modal-grid {
        height: auto;
    }
    .modal-col {
        width: 1fr;
        height: auto;
        padding-right: 1;
    }
    .modal-title {
        text-style: bold;
    }
    .modal-actions {
        height: 3;
        margin-top: 1;
        align: right middle;
    }
    """

    def __init__(self, exposure: ResolvedExposure, config: SecopsProjectConfig, dataset: SecopsDataset) -> None:
        super().__init__()
        self.exposure = exposure
        self.config = config
        self.dataset = dataset

    def compose(self) -> ComposeResult:
        exp = self.exposure
        with Vertical(id="triage-dialog"):
            yield Label(
                f"Triage: {exp.item.item_id} on {exp.target.target_name} ({exp.target.target_id})",
                classes="modal-title",
            )
            yield Static(
                f"Score: {exp.priority_score} ({exp.priority_label}) | Severity: {exp.item.severity}",
                id="triage-score-preview",
            )
            with Horizontal(classes="modal-grid"):
                with Vertical(classes="modal-col"):
                    yield Label("Status:")
                    yield Select(
                        [(s, s) for s in sorted(ALL_STATUSES)],
                        value=exp.status if exp.status in ALL_STATUSES else "unpatched",
                        allow_blank=False,
                        id="triage-status",
                        compact=True,
                    )
                    yield Label("Planned PI:")
                    yield Input(value=exp.planned_pi, placeholder="PI-2027-Q1", id="triage-pi", compact=True)
                    yield Label("Planned Sprint:")
                    yield Input(value=exp.planned_sprint, placeholder="S27-4", id="triage-sprint", compact=True)
                    yield Label("Planned Date:")
                    yield Input(
                        value=exp.planned_date.isoformat() if exp.planned_date else "",
                        placeholder="YYYY-MM-DD",
                        id="triage-planned-date",
                        compact=True,
                    )
                with Vertical(classes="modal-col"):
                    yield Label("Ticket:")
                    yield Input(value=exp.ticket, placeholder="SEC-101", id="triage-ticket", compact=True)
                    yield Label("Compensating Control:")
                    yield Select(
                        [("(none)", "")] + [(c, c) for c in COMPENSATING_CONTROLS],
                        value=exp.compensating_control if exp.compensating_control in COMPENSATING_CONTROLS else "",
                        allow_blank=False,
                        id="triage-control",
                        compact=True,
                    )
                    yield Label("Reachability:")
                    yield Select(
                        [("(unspecified)", "")] + [(r, r) for r in REACHABILITIES],
                        value=exp.reachability if exp.reachability in REACHABILITIES else "",
                        allow_blank=False,
                        id="triage-reachability",
                        compact=True,
                    )
                    yield Label("Current Version:")
                    yield Input(value=exp.current_version, placeholder="Deployed version", id="triage-version", compact=True)
            yield Label("Notes:")
            yield Input(value=exp.notes, placeholder="Remediation or mitigation notes", id="triage-notes", compact=True)
            with Horizontal(classes="modal-actions"):
                yield Button("Save", variant="primary", id="triage-save")
                yield Button("Cancel", id="triage-cancel")

    def on_select_changed(self, _event: Select.Changed) -> None:
        exp = self.exposure
        status = _sel_value(self.query_one("#triage-status", Select), exp.status)
        ctrl = _sel_value(self.query_one("#triage-control", Select), "")
        reach = _sel_value(self.query_one("#triage-reachability", Select), "")
        is_open = status not in {"patched", "upgraded", "mitigated", "accepted", "not_applicable"}
        prio = compute_priority(
            item=exp.item,
            target=exp.target,
            effective_exposure=exp.exposure,
            max_exposure=exp.max_exposure,
            is_internet_facing=exp.is_internet_facing,
            is_network_bridge=exp.is_network_bridge,
            compensating_control=ctrl,
            reachability=reach,
            is_open=is_open,
            is_overdue=exp.is_overdue,
            taxonomy=self.dataset.taxonomy,
            weights=self.config.priority_weights or None,
        )
        self.query_one("#triage-score-preview", Static).update(
            f"Live Score: {prio.score} ({prio.priority_label}) | Severity: {exp.item.severity}"
        )

    def action_cancel(self) -> None:
        self.dismiss(None)

    def action_save(self) -> None:
        raw_pd = self.query_one("#triage-planned-date", Input).value.strip()
        p_date: Optional[datetime.date] = None
        if raw_pd:
            try:
                p_date = datetime.date.fromisoformat(raw_pd)
            except ValueError:
                self.app.notify(f"Invalid planned_date {raw_pd!r}; expected YYYY-MM-DD.", severity="error")
                return
        self.dismiss({
            "status": _sel_value(self.query_one("#triage-status", Select), "unpatched"),
            "planned_pi": self.query_one("#triage-pi", Input).value.strip(),
            "planned_sprint": self.query_one("#triage-sprint", Input).value.strip(),
            "planned_date": p_date,
            "ticket": self.query_one("#triage-ticket", Input).value.strip(),
            "compensating_control": _sel_value(self.query_one("#triage-control", Select), ""),
            "reachability": _sel_value(self.query_one("#triage-reachability", Select), ""),
            "current_version": self.query_one("#triage-version", Input).value.strip(),
            "notes": self.query_one("#triage-notes", Input).value.strip(),
        })

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "triage-cancel":
            self.dismiss(None)
            return
        if event.button.id == "triage-save":
            self.action_save()


class NewFindingModal(ModalScreen[Optional[Dict[str, Any]]]):
    """Modal dialog to log a new incident, risk, bug bounty, advisory, or CVE offline."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
        Binding("ctrl+s", "save", "Create"),
    ]

    DEFAULT_CSS = """
    NewFindingModal {
        align: center middle;
    }
    #nf-dialog {
        width: 76;
        height: auto;
        max-height: 22;
        border: thick $accent;
        background: $surface;
        padding: 0 1;
    }
    .modal-grid {
        height: auto;
    }
    .modal-col {
        width: 1fr;
        height: auto;
        padding-right: 1;
    }
    .modal-title {
        text-style: bold;
    }
    .modal-actions {
        height: 3;
        margin-top: 1;
        align: right middle;
    }
    """

    def __init__(self, target_options: List[tuple[str, str]]) -> None:
        super().__init__()
        self.target_options = target_options

    def compose(self) -> ComposeResult:
        with Vertical(id="nf-dialog"):
            yield Label("Log New Finding / Incident (Offline)", classes="modal-title")
            yield Static("Derived Severity: critical (exploit: active)", id="nf-severity-preview")
            with Horizontal(classes="modal-grid"):
                with Vertical(classes="modal-col"):
                    yield Label("Target:")
                    yield Select(
                        self.target_options,
                        value=self.target_options[0][1] if self.target_options else Select.NULL,
                        allow_blank=False,
                        id="nf-target",
                        compact=True,
                    )
                    yield Label("Type:")
                    yield Select(
                        [(t, t) for t in ("incident", "cve", "advisory", "bug_bounty", "risk")],
                        value="incident",
                        allow_blank=False,
                        id="nf-type",
                        compact=True,
                    )
                    yield Label("Item ID (optional / CVE-*):")
                    yield Input(placeholder="Blank -> SEC-<team>-NNN", id="nf-item-id", compact=True)
                    yield Label("Title:")
                    yield Input(placeholder="Short description", id="nf-title", compact=True)
                with Vertical(classes="modal-col"):
                    yield Label("Business Impact:")
                    yield Select([(x, x) for x in IMPACT_LEVELS], value="high", allow_blank=False, id="nf-impact", compact=True)
                    yield Label("Exploitability:")
                    yield Select([(x, x) for x in EXPLOITABILITY_LEVELS], value="active", allow_blank=False, id="nf-exploitability", compact=True)
                    yield Label("Status:")
                    yield Select([("unpatched", "unpatched"), ("in_progress", "in_progress")], value="unpatched", allow_blank=False, id="nf-status", compact=True)
                    yield Label("Planned PI / Sprint:")
                    yield Input(placeholder="PI-2027-Q1 / S27-4", id="nf-pi-sprint", compact=True)
            with Horizontal(classes="modal-grid"):
                with Vertical(classes="modal-col"):
                    yield Label("Ticket:")
                    yield Input(placeholder="Optional ticket ID", id="nf-ticket", compact=True)
                with Vertical(classes="modal-col"):
                    yield Label("Notes:")
                    yield Input(placeholder="Optional notes", id="nf-notes", compact=True)
            with Horizontal(classes="modal-actions"):
                yield Button("Create", variant="primary", id="nf-save")
                yield Button("Cancel", id="nf-cancel")

    def on_select_changed(self, _event: Select.Changed) -> None:
        imp = _sel_value(self.query_one("#nf-impact", Select), "medium")
        exp = _sel_value(self.query_one("#nf-exploitability", Select), "easy_poc")
        sev, mat = map_impact_exploitability(imp, exp)
        self.query_one("#nf-severity-preview", Static).update(
            f"Derived Severity: {sev} (exploit: {mat})"
        )

    def action_cancel(self) -> None:
        self.dismiss(None)

    def action_save(self) -> None:
        tid = _sel_value(self.query_one("#nf-target", Select), "")
        title = self.query_one("#nf-title", Input).value.strip()
        iid = self.query_one("#nf-item-id", Input).value.strip()
        if not tid:
            self.app.notify("Target is required.", severity="error")
            return
        if not title and not CVE_ID_RE.match(iid):
            self.app.notify("Title is required for new findings.", severity="error")
            return
        self.dismiss({
            "target_id": tid,
            "item_type": _sel_value(self.query_one("#nf-type", Select), "incident"),
            "item_id": iid,
            "title": title,
            "impact": _sel_value(self.query_one("#nf-impact", Select), "medium"),
            "exploitability": _sel_value(self.query_one("#nf-exploitability", Select), "easy_poc"),
            "status": _sel_value(self.query_one("#nf-status", Select), "unpatched"),
            "pi_sprint": self.query_one("#nf-pi-sprint", Input).value.strip(),
            "ticket": self.query_one("#nf-ticket", Input).value.strip(),
            "notes": self.query_one("#nf-notes", Input).value.strip(),
        })

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "nf-cancel":
            self.dismiss(None)
            return
        if event.button.id == "nf-save":
            self.action_save()


class SecopsTuiApp(App[None]):
    """Interactive terminal triage and prioritization workspace for ``doxtr-secops``."""

    TITLE = "doxtr-secops Interactive Triage"
    BINDINGS = [
        Binding("e", "edit_selected", "Triage"),
        Binding("n", "new_finding", "New Finding"),
        Binding("x", "export_xlsx", "Export XLSX"),
        Binding("o", "toggle_open", "Toggle Open"),
        Binding("r", "reload_data", "Reload"),
        Binding("q", "quit", "Quit"),
    ]

    CSS = """
    #tui-controls {
        height: auto;
        padding: 0 1;
        margin-top: 1;
    }
    #tui-team-select {
        width: 28;
        margin-right: 1;
    }
    #tui-search {
        width: 1fr;
        margin-right: 1;
    }
    #tui-open-toggle {
        width: 18;
    }
    #tui-health-bar {
        padding: 0 1;
        margin: 1 0;
        color: $text-muted;
    }
    #tui-table {
        height: 1fr;
    }
    """

    def __init__(
        self,
        config: SecopsProjectConfig,
        *,
        vs_filter: str = "",
        art_filter: str = "",
        team_filter: str = "",
        today: Optional[datetime.date] = None,
    ) -> None:
        super().__init__()
        self.project_config = config
        self.vs_filter = vs_filter.strip()
        self.art_filter = art_filter.strip()
        self.team_filter = team_filter.strip()
        self.today_override = today
        self.open_only = True
        self.search_text = ""
        self.dataset: SecopsDataset = load_dataset_from_project_config(config, today=today)
        self.visible_exposures: List[ResolvedExposure] = []

    def _team_choices(self) -> List[tuple[str, str]]:
        teams = sorted({tg.team for tg in self.dataset.targets.values() if tg.team})
        return [("All Teams", "")] + [(t, t) for t in teams]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        choices = self._team_choices()
        initial_team = ""
        if self.team_filter:
            for _lbl, val in choices:
                if val.lower() == self.team_filter.lower() or (val and slugify(val) == slugify(self.team_filter)):
                    initial_team = val
                    break
        with Horizontal(id="tui-controls"):
            yield Select(choices, value=initial_team, allow_blank=False, id="tui-team-select")
            yield Input(placeholder="Filter by ID, title, target, CVE...", id="tui-search")
            yield Button("Open Only: ON", variant="primary", id="tui-open-toggle")
        yield Static("", id="tui-health-bar")
        yield DataTable(id="tui-table", cursor_type="row")
        yield Footer()

    def on_mount(self) -> None:
        tbl = self.query_one("#tui-table", DataTable)
        tbl.add_columns("#", "Priority", "Score", "Item", "Target", "Component", "Status", "Planned", "Ticket", "Flags")
        self._refresh_view()

    def _active_team(self) -> str:
        try:
            return _sel_value(self.query_one("#tui-team-select", Select), "")
        except Exception:
            return self.team_filter

    def _refresh_view(self) -> None:
        active_team = self._active_team()
        flt: Dict[str, Optional[str]] = {
            "value-stream": self.vs_filter or None,
            "art": self.art_filter or None,
            "team": active_team or None,
            "state": "open" if self.open_only else None,
        }
        exps = filter_exposures(self.dataset.exposures, flt, taxonomy=self.dataset.taxonomy)
        ordered = sort_exposures(exps, taxonomy=self.dataset.taxonomy)

        q = self.search_text.strip().lower()
        if q:
            ordered = [
                e
                for e in ordered
                if q in f"{e.item.item_id} {e.item.title} {e.target.target_id} {e.target.target_name} {e.component} {e.status} {e.ticket}".lower()
            ]
        self.visible_exposures = ordered

        # Update Application Health strip
        scoped_targets = [
            tg
            for tg in self.dataset.targets.values()
            if (not self.vs_filter or tg.value_stream.lower() == self.vs_filter.lower())
            and (not self.art_filter or tg.art.lower() == self.art_filter.lower() or slugify(tg.art) == slugify(self.art_filter))
            and (not active_team or tg.team.lower() == active_team.lower())
        ]
        health = compute_target_health(
            filter_exposures(self.dataset.exposures, {"value-stream": self.vs_filter or None, "art": self.art_filter or None, "team": active_team or None}, taxonomy=self.dataset.taxonomy),
            targets=scoped_targets,
            taxonomy=self.dataset.taxonomy,
        )
        health_txt = " | ".join(f"{h.target_name}: {h.max_score} [{h.posture_summary}]" for h in health[:6])
        self.query_one("#tui-health-bar", Static).update(
            f"Apps ({len(health)}): {health_txt}" if health_txt else "No targets in active scope."
        )

        tbl = self.query_one("#tui-table", DataTable)
        tbl.clear()
        for idx, exp in enumerate(ordered, start=1):
            flags: List[str] = []
            if exp.is_active_incident:
                flags.append("INCIDENT")
            if exp.is_overdue:
                flags.append("SLA")
            if exp.item.kev:
                flags.append("KEV")
            if exp.is_internet_facing:
                flags.append("NET")
            if exp.is_implied:
                flags.append("IMPLIED")
            planned = exp.planned_sprint or exp.planned_pi or (exp.planned_date.isoformat() if exp.planned_date else "-")
            tbl.add_row(
                str(idx),
                exp.priority_label,
                str(exp.priority_score),
                f"{exp.item.item_id}: {exp.item.title[:36]}",
                exp.target.target_name,
                exp.component or "-",
                exp.status,
                planned,
                exp.ticket or "-",
                ",".join(flags) or "-",
            )

    def _reload_dataset(self) -> None:
        self.dataset = load_dataset_from_project_config(self.project_config, today=self.today_override)
        self._refresh_view()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "tui-team-select":
            self._refresh_view()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "tui-search":
            self.search_text = event.value
            self._refresh_view()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "tui-open-toggle":
            self.action_toggle_open()

    def on_data_table_row_selected(self, _event: DataTable.RowSelected) -> None:
        self.action_edit_selected()

    def action_toggle_open(self) -> None:
        self.open_only = not self.open_only
        btn = self.query_one("#tui-open-toggle", Button)
        btn.label = f"Open Only: {'ON' if self.open_only else 'OFF'}"
        self._refresh_view()

    def action_reload_data(self) -> None:
        self._reload_dataset()
        self.notify("Reloaded SecOps dataset from disk.")

    def action_edit_selected(self) -> None:
        if not self.visible_exposures:
            self.notify("No finding selected.", severity="warning")
            return
        tbl = self.query_one("#tui-table", DataTable)
        row_idx = tbl.cursor_row
        if row_idx < 0 or row_idx >= len(self.visible_exposures):
            return
        exp = self.visible_exposures[row_idx]

        def _on_close(result: Optional[Dict[str, Any]]) -> None:
            if not result:
                return
            tg = exp.target
            prev = exp.remediation
            updated = apply_lifecycle_timestamps(
                prev,
                RemediationRecord(
                    item_id=exp.item.item_id,
                    target_id=tg.target_id,
                    component=exp.component,
                    status=result["status"],
                    current_version=result["current_version"],
                    remediation_type=prev.remediation_type if prev else "",
                    reported_by=prev.reported_by if (prev and prev.reported_by) else tg.team,
                    started_at=prev.started_at if prev else None,
                    resolved_at=prev.resolved_at if prev else None,
                    planned_pi=result["planned_pi"],
                    planned_sprint=result["planned_sprint"],
                    planned_date=result["planned_date"],
                    ticket=result["ticket"],
                    notes=result["notes"],
                    compensating_control=result["compensating_control"],
                    reachability=result["reachability"],
                ),
                today=self.dataset.today,
            )
            team_tids = {t.target_id for t in self.dataset.targets.values() if t.team == tg.team and t.art == tg.art}
            written = save_team_remediations(
                self.project_config.remediations_dir_path,
                team=tg.team,
                art=tg.art,
                team_target_ids=team_tids,
                existing_remediations=self.dataset.remediations,
                updates=[updated],
            )
            self._reload_dataset()
            self.notify(f"Saved {exp.item.item_id} -> {written.name}")

        self.push_screen(TriageModal(exp, self.project_config, self.dataset), _on_close)

    def action_new_finding(self) -> None:
        active_team = self._active_team()
        targets = [
            tg
            for tg in sorted(self.dataset.targets.values(), key=lambda t: (t.team.lower(), t.target_name.lower()))
            if not active_team or tg.team == active_team
        ]
        if not targets:
            self.notify("No targets available in active scope.", severity="error")
            return
        options = [(f"{tg.target_name} ({tg.target_id}) [{tg.team}]", tg.target_id) for tg in targets]

        def _on_close(result: Optional[Dict[str, Any]]) -> None:
            if not result:
                return
            tg = self.dataset.targets[result["target_id"]]
            iid = result["item_id"]
            if not iid:
                iid = next_deterministic_item_id(self.dataset.items.keys(), tg.team, prefix=self.project_config.id_prefix)

            cache_p = self.project_config.cve_cache_path
            cve_cache = OfflineCveCache.from_file(cache_p) if cache_p is not None and cache_p.is_file() else None
            cached = cve_cache.lookup(iid) if (cve_cache is not None and CVE_ID_RE.match(iid)) else None
            sev, exp_mat = map_impact_exploitability(result["impact"], result["exploitability"])

            new_item = ItemRecord(
                item_id=iid,
                item_type=result["item_type"] if result["item_type"] in ITEM_TYPES else "incident",
                title=result["title"] or (cached["title"] if cached else iid),
                severity=(cached["severity"] if (cached and cached.get("severity") and not result["title"]) else sev),
                raised_at=self.dataset.today,
                owner_team=tg.team,
                cve_ids=(iid.upper(),) if CVE_ID_RE.match(iid) else (),
                cvss_score=cached["cvss_score"] if cached else None,
                cvss_vector=cached["cvss_vector"] if cached else "",
                cwe=cached["cwe"] if cached else (),
                kev=bool(cached["kev"]) if cached else False,
                epss=cached["epss"] if cached else None,
                exploit_maturity=(cached["exploit_maturity"] if (cached and cached.get("exploit_maturity")) else exp_mat),
                url=cached["url"] if cached else "",
            )
            pi_val, sp_val = parse_planned_pi_sprint(result["pi_sprint"], self.dataset.period_entries)
            init_rem = apply_lifecycle_timestamps(
                None,
                RemediationRecord(
                    item_id=iid,
                    target_id=tg.target_id,
                    status=result["status"],
                    reported_by=tg.team,
                    planned_pi=pi_val,
                    planned_sprint=sp_val,
                    ticket=result["ticket"],
                    notes=result["notes"],
                ),
                today=self.dataset.today,
            )
            team_tids = {t.target_id for t in self.dataset.targets.values() if t.team == tg.team and t.art == tg.art}
            upsert_new_finding(
                items_path=self.project_config.items_file_path,
                remediations_dir=self.project_config.remediations_dir_path,
                existing_items=list(self.dataset.items.values()),
                new_item=new_item,
                initial_remediation=init_rem,
                team=tg.team,
                art=tg.art,
                team_target_ids=team_tids,
                existing_remediations=self.dataset.remediations,
            )
            self._reload_dataset()
            self.notify(f"Created {iid} on {tg.target_id}")

        self.push_screen(NewFindingModal(options), _on_close)

    def action_export_xlsx(self) -> None:
        active_team = self._active_team()
        exported = export_team_workbooks(
            self.dataset,
            out_dir=self.project_config.outbox_dir_path,
            teams=[active_team] if active_team else None,
            arts=[self.art_filter] if self.art_filter else None,
            value_streams=[self.vs_filter] if self.vs_filter else None,
            priority_weights=self.project_config.priority_weights or None,
            today=self.dataset.today,
        )
        if exported:
            self.notify(f"Exported {len(exported)} workbook(s) to {self.project_config.outbox_dir_path}")
        else:
            self.notify("No workbooks exported for current scope.", severity="warning")
