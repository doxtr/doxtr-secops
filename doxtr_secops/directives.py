"""Sphinx directives and ``:secops:`` inline role for ``doxtr-secops``."""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import warnings
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from docutils import nodes
from docutils.parsers.rst import Directive, directives
from sphinx.errors import ExtensionError
from sphinx.util import logging

from doxtr_data_core import get_merged_query_functions
from doxtr_data_core.query import QueryError

from .config import SecopsProjectConfig, find_secops_config, load_secops_config
from .engine import (
    build_dataset,
    compute_active_findings,
    compute_summary_metrics,
    compute_target_health,
    filter_exposures,
    sort_exposures,
)
from .links import DEFAULT_CVE_URL_TEMPLATE, SecopsLinkResolver
from .loader import load_secops_tables
from .model import CVE_ID_RE, SecopsDataset, ValidationIssue
from .nodes import (
    secops_active_findings_node,
    secops_app_health_node,
    secops_filter_bar_node,
    secops_summary_node,
    secops_timeline_svg_node,
)
from .periods import build_secops_period_context
from .renderers.table import build_matrix_nodes, build_table_nodes, build_top_actions_nodes
from .renderers.timeline import build_roadmap_puml_nodes, can_use_roadmap_plantuml
from .taxonomy import TaxonomyConfig

logger = logging.getLogger(__name__)

_VALID_VIEWS = frozenset({"table", "matrix", "summary", "timeline", "top-actions", "app-health", "active-findings"})
_VALID_RENDERERS = frozenset({"auto", "plantuml", "svg"})
_METRIC_ROLE_RE = re.compile(r"^metric:([a-zA-Z0-9_]+)(?:\(([^)]*)\))?$")


def _get_sphinx_app(env: Any) -> Any:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return getattr(env, "app", None) or getattr(env, "_app", None)


def _parse_bool_opt(raw: Any, default: bool) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    low = str(raw).strip().lower()
    if low in ("true", "yes", "1", "on"):
        return True
    if low in ("false", "no", "0", "off"):
        return False
    return default


def _parse_iso_date_opt(raw: Any, label: str) -> Optional[datetime.date]:
    if raw is None:
        return None
    if isinstance(raw, datetime.date):
        return raw
    text = str(raw).strip()
    if not text:
        return None
    try:
        return datetime.date.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"Invalid {label} date {raw!r}; expected YYYY-MM-DD.") from exc


def _emit_validation_issues(
    issues: List[ValidationIssue],
    env: Any,
    *,
    strict: bool,
    fail_on: SequenceLike = (),
    location: Any = None,
) -> None:
    warned = getattr(env, "_doxtr_secops_warned", None)
    if warned is None:
        warned = set()
        if env is not None:
            env._doxtr_secops_warned = warned

    fail_codes = {str(c).strip() for c in (fail_on or ()) if str(c).strip()}
    blocking: List[ValidationIssue] = []

    for issue in issues:
        if issue.severity == "info":
            logger.info("[doxtr-secops] %s", issue.message)
            continue

        dedup_key = (issue.code, issue.item_id, issue.target_id, issue.source, issue.row_number, issue.message)
        if dedup_key not in warned:
            warned.add(dedup_key)
            loc = location or issue.format_location()
            logger.warning(
                "[doxtr-secops] %s (%s)",
                issue.message,
                issue.format_location(),
                location=loc,
                type="secops",
                subtype=issue.code,
            )

        if strict or issue.severity == "error" or issue.code in fail_codes:
            blocking.append(issue)

    if blocking:
        summary = "; ".join(f"[{b.code}] {b.message}" for b in blocking[:5])
        if len(blocking) > 5:
            summary += f" (+{len(blocking) - 5} more)"
        raise ExtensionError(f"doxtr-secops strict validation failed: {summary}")


def _resolve_project_config(config: Any, srcdir: Path) -> Optional[SecopsProjectConfig]:
    explicit_cfg = getattr(config, "doxtr_secops_config", None) if config is not None else None
    if explicit_cfg:
        cp = Path(str(explicit_cfg))
        if not cp.is_absolute():
            cp = (srcdir / cp).resolve()
        return load_secops_config(cp)
    has_explicit_src = bool(
        config is not None
        and (
            getattr(config, "doxtr_secops_source", None)
            or getattr(config, "doxtr_secops_targets", None)
        )
    )
    if has_explicit_src:
        return None
    found = find_secops_config(srcdir)
    return load_secops_config(found) if found is not None else None


def _resolve_and_load_dataset(
    env: Any,
    *,
    source: Any = None,
    targets: Optional[str] = None,
    items: Optional[str] = None,
    remediations: Optional[str] = None,
    today: Optional[datetime.date] = None,
    grace_days: Optional[int] = None,
    strict: bool = False,
    location: Any = None,
) -> SecopsDataset:
    config = getattr(env, "config", None)
    srcdir = Path(str(getattr(env, "srcdir", "."))).resolve()
    docname = getattr(env, "docname", "index")
    docdir = (srcdir / docname).parent

    proj_cfg = _resolve_project_config(config, srcdir)

    eff_source = source if source is not None else getattr(config, "doxtr_secops_source", None)
    eff_targets = targets if targets is not None else getattr(config, "doxtr_secops_targets", None)
    eff_items = items if items is not None else getattr(config, "doxtr_secops_items", None)
    eff_rems = remediations if remediations is not None else getattr(config, "doxtr_secops_remediations", None)

    if proj_cfg is not None:
        if not eff_source and not eff_targets and proj_cfg.source:
            eff_source = proj_cfg.source
        if not eff_targets and proj_cfg.targets and not eff_source:
            eff_targets = proj_cfg.targets
        if not eff_items and proj_cfg.items and not eff_source:
            eff_items = proj_cfg.items
        if not eff_rems and proj_cfg.remediations and not eff_source:
            eff_rems = proj_cfg.remediations

    cfg_today_raw = getattr(config, "doxtr_secops_today", None)
    if not cfg_today_raw and proj_cfg is not None and proj_cfg.today:
        cfg_today_raw = proj_cfg.today
    cfg_today = _parse_iso_date_opt(cfg_today_raw, "doxtr_secops_today")
    eff_today = today or cfg_today or datetime.date.today()

    cfg_grace = getattr(config, "doxtr_secops_grace_days", None)
    if cfg_grace is None and proj_cfg is not None:
        cfg_grace = proj_cfg.grace_days
    eff_grace = int(grace_days if grace_days is not None else (cfg_grace if cfg_grace is not None else 14))

    base_dirs_list: List[Path] = [docdir, srcdir]
    if proj_cfg is not None and proj_cfg.root_dir not in base_dirs_list:
        base_dirs_list.append(proj_cfg.root_dir)
    base_dirs = tuple(base_dirs_list)

    cache = getattr(env, "_doxtr_secops_cache", None)
    if not isinstance(cache, dict):
        cache = {}
        if env is not None:
            env._doxtr_secops_cache = cache

    crit_map = getattr(config, "doxtr_secops_criticality_map", None) or (proj_cfg.criticality_map if proj_cfg else {})
    env_map = getattr(config, "doxtr_secops_environment_map", None) or (proj_cfg.environment_map if proj_cfg else {})
    dc_map = getattr(config, "doxtr_secops_data_classification_map", None) or (proj_cfg.data_classification_map if proj_cfg else {})
    prio_map = getattr(config, "doxtr_secops_priority_map", None) or (proj_cfg.priority_map if proj_cfg else {})
    taxonomy = TaxonomyConfig.from_config(
        config,
        criticality_map=crit_map or None,
        environment_map=env_map or None,
        data_classification_map=dc_map or None,
        priority_map=prio_map or None,
    )
    raw_weights = getattr(config, "doxtr_secops_priority_weights", None) or (proj_cfg.priority_weights if proj_cfg else None)
    priority_weights = raw_weights if isinstance(raw_weights, dict) else None
    tax_payload = json.dumps(
        {
            "criticality": crit_map or {},
            "environment": env_map or {},
            "data_classification": dc_map or {},
            "priority": prio_map or {},
            "weights": priority_weights or {},
        },
        sort_keys=True,
        default=str,
    )
    tax_digest = hashlib.sha1(tax_payload.encode("utf-8")).hexdigest()[:12]

    cache_key = (
        repr(eff_source),
        str(eff_targets or ""),
        str(eff_items or ""),
        str(eff_rems or ""),
        str(docdir),
        str(proj_cfg.root_dir) if proj_cfg else "",
        eff_today.isoformat(),
        eff_grace,
        tax_digest,
    )

    if cache_key in cache:
        dataset: SecopsDataset = cache[cache_key]
        for sf in dataset.source_files:
            try:
                env.note_dependency(sf)
            except AttributeError:
                pass
    else:
        def _note_dep(path_str: str) -> None:
            try:
                env.note_dependency(path_str)
            except AttributeError:
                pass

        loaded = load_secops_tables(
            eff_source,
            targets_path=eff_targets,
            items_path=eff_items,
            remediations_path=eff_rems,
            base_dirs=base_dirs,
            note_dependency=_note_dep,
        )

        extra_cals: Dict[str, Any] = {}
        if proj_cfg is not None and proj_cfg.period_calendars:
            for ck, cv in proj_cfg.period_calendars.items():
                if isinstance(cv, dict) and cv.get("file"):
                    c_copy = dict(cv)
                    resolved_f = proj_cfg.resolve_path(str(c_copy["file"]))
                    if resolved_f is not None:
                        c_copy["file"] = str(resolved_f)
                    extra_cals[ck] = c_copy
                else:
                    extra_cals[ck] = cv

        p_ctx, p_index, p_entries = build_secops_period_context(
            config,
            srcdir=str(srcdir),
            docdir=str(Path(docname).parent),
            today=eff_today,
            extra_calendars=extra_cals or None,
            note_dependency=_note_dep,
            warn=lambda msg: logger.warning(msg, location=location),
        )

        dataset = build_dataset(
            loaded,
            today=eff_today,
            grace_days=eff_grace,
            period_ctx=p_ctx,
            period_index=p_index,
            period_entries=p_entries,
            taxonomy=taxonomy,
            priority_weights=priority_weights,
        )
        cache[cache_key] = dataset

    eff_strict = bool(strict or getattr(config, "doxtr_secops_strict", False) or (proj_cfg.strict if proj_cfg else False))
    fail_on = getattr(config, "doxtr_secops_fail_on", ()) or (proj_cfg.fail_on if proj_cfg else ())
    _emit_validation_issues(
        dataset.issues,
        env,
        strict=eff_strict,
        fail_on=fail_on,
        location=location,
    )
    return dataset


SequenceLike = Any


class SecopsViewDirective(Directive):
    """Unified ``.. secops-view::`` directive supporting table, matrix, summary, and timeline views."""

    required_arguments = 0
    optional_arguments = 1
    final_argument_whitespace = True
    has_content = False

    default_view: Optional[str] = None

    option_spec = {
        "source": directives.unchanged,
        "targets": directives.unchanged,
        "items": directives.unchanged,
        "remediations": directives.unchanged,
        "view": directives.unchanged,
        "renderer": directives.unchanged,
        "scale": directives.unchanged,
        "show-calendar-bands": directives.unchanged,
        "type": directives.unchanged,
        "state": directives.unchanged,
        "team": directives.unchanged,
        "value-stream": directives.unchanged,
        "vs": directives.unchanged,
        "art": directives.unchanged,
        "env": directives.unchanged,
        "exposure": directives.unchanged,
        "internet-facing": directives.unchanged,
        "bridge": directives.unchanged,
        "criticality": directives.unchanged,
        "priority": directives.unchanged,
        "data-classification": directives.unchanged,
        "auth-boundary": directives.unchanged,
        "compliance": directives.unchanged,
        "exploit-maturity": directives.unchanged,
        "compensating-control": directives.unchanged,
        "reachability": directives.unchanged,
        "component": directives.unchanged,
        "target": directives.unchanged,
        "severity": directives.unchanged,
        "pi": directives.unchanged,
        "sprint": directives.unchanged,
        "cve": directives.unchanged,
        "kev": directives.unchanged,
        "overdue": directives.unchanged,
        "implied": directives.unchanged,
        "query": directives.unchanged,
        "group-by": directives.unchanged,
        "sort": directives.unchanged,
        "columns": directives.unchanged,
        "caption": directives.unchanged,
        "class": directives.class_option,
        "interactive": directives.unchanged,
        "top-n": directives.positive_int,
        "facets": directives.unchanged,
        "scope": directives.unchanged,
        "today": directives.unchanged,
        "grace-days": directives.nonnegative_int,
        "strict": directives.flag,
    }

    def run(self) -> List[nodes.Node]:
        env = self.state.document.settings.env
        app = _get_sphinx_app(env)
        config = getattr(env, "config", None)
        docname = getattr(env, "docname", "index")
        location = (docname, self.lineno)

        title = self.arguments[0].strip() if self.arguments else ""
        caption = self.options.get("caption")
        view = (self.default_view or self.options.get("view") or "table").strip().lower()
        if view in ("findings", "active"):
            view = "active-findings"
        if view not in _VALID_VIEWS:
            raise self.error(
                f"Invalid :view: {view!r}; expected one of {sorted(_VALID_VIEWS)}."
            )

        renderer_opt = (
            self.options.get("renderer")
            or getattr(config, "doxtr_secops_timeline_renderer", "auto")
            or "auto"
        ).strip().lower()
        if renderer_opt not in _VALID_RENDERERS:
            raise self.error(
                f"Invalid :renderer: {renderer_opt!r}; expected one of {sorted(_VALID_RENDERERS)}."
            )

        try:
            today_override = _parse_iso_date_opt(self.options.get("today"), ":today:")
            dataset = _resolve_and_load_dataset(
                env,
                source=self.options.get("source"),
                targets=self.options.get("targets"),
                items=self.options.get("items"),
                remediations=self.options.get("remediations"),
                today=today_override,
                grace_days=self.options.get("grace-days"),
                strict="strict" in self.options,
                location=location,
            )
        except ExtensionError:
            raise
        except Exception as exc:
            raise self.error(f"doxtr-secops error: {exc}") from exc

        filters = {
            "type": self.options.get("type"),
            "state": self.options.get("state"),
            "team": self.options.get("team"),
            "value-stream": self.options.get("value-stream") or self.options.get("vs"),
            "art": self.options.get("art"),
            "env": self.options.get("env"),
            "exposure": self.options.get("exposure"),
            "internet-facing": self.options.get("internet-facing"),
            "bridge": self.options.get("bridge"),
            "criticality": self.options.get("criticality"),
            "priority": self.options.get("priority"),
            "data-classification": self.options.get("data-classification"),
            "auth-boundary": self.options.get("auth-boundary"),
            "compliance": self.options.get("compliance"),
            "exploit-maturity": self.options.get("exploit-maturity"),
            "compensating-control": self.options.get("compensating-control"),
            "reachability": self.options.get("reachability"),
            "component": self.options.get("component"),
            "target": self.options.get("target"),
            "severity": self.options.get("severity"),
            "pi": self.options.get("pi"),
            "sprint": self.options.get("sprint"),
            "cve": self.options.get("cve"),
            "kev": self.options.get("kev"),
            "overdue": self.options.get("overdue"),
            "implied": self.options.get("implied"),
        }
        custom_funcs = get_merged_query_functions(config, extra_attr="doxtr_secops_query_functions")
        try:
            filtered = filter_exposures(
                dataset.exposures,
                filters,
                query_expr=self.options.get("query"),
                custom_functions=custom_funcs,
                taxonomy=dataset.taxonomy,
            )
        except QueryError as exc:
            raise self.error(f"Invalid :query: expression: {exc}") from exc

        exposures = sort_exposures(
            filtered,
            sort_by=self.options.get("sort"),
            taxonomy=dataset.taxonomy,
        )
        group_by = (self.options.get("group-by") or ("team" if view == "summary" else "none")).strip().lower()

        link_resolver = SecopsLinkResolver(
            app,
            cve_url_template=getattr(config, "doxtr_secops_cve_url_template", DEFAULT_CVE_URL_TEMPLATE),
            ticket_url_template=getattr(config, "doxtr_secops_ticket_url_template", ""),
        )
        interactive = _parse_bool_opt(
            self.options.get("interactive"),
            bool(getattr(config, "doxtr_secops_interactive", True)),
        )
        extra_classes = self.options.get("class") or []
        scope = (self.options.get("scope") or "default").strip() or "default"
        facets = (self.options.get("facets") or "").strip()
        raw_id = f"{docname}:{self.lineno}:{view}:{title}"
        table_id = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:10]

        if view == "table":
            return build_table_nodes(
                exposures,
                group_by=group_by,
                columns=self.options.get("columns"),
                link_resolver=link_resolver,
                title=title,
                caption=caption,
                extra_classes=extra_classes,
                interactive=interactive,
                table_id=table_id,
                taxonomy=dataset.taxonomy,
                scope=scope,
                facets=facets,
            )

        if view == "top-actions":
            top_n = int(self.options.get("top-n") or 3)
            return build_top_actions_nodes(
                exposures,
                top_n=top_n,
                group_by=group_by,
                link_resolver=link_resolver,
                title=title or "What Each Team Must Do First",
                caption=caption,
                extra_classes=extra_classes,
                interactive=interactive,
                table_id=table_id,
                taxonomy=dataset.taxonomy,
                scope=scope,
                facets=facets,
            )

        if view == "app-health":
            target_pool = list(dataset.targets.values())
            # Narrow target pool using target/team/vs/art/env directive filters
            flt_targets = []
            for tg in target_pool:
                if filters.get("team") and tg.team.lower() not in {x.strip().lower() for x in filters["team"].split(",")}:
                    continue
                if filters.get("art") and tg.art.lower() not in {x.strip().lower() for x in filters["art"].split(",")}:
                    continue
                if filters.get("value-stream") and tg.value_stream.lower() not in {x.strip().lower() for x in filters["value-stream"].split(",")}:
                    continue
                if filters.get("target") and tg.target_id.lower() not in {x.strip().lower() for x in filters["target"].split(",")} and tg.target_name.lower() not in {x.strip().lower() for x in filters["target"].split(",")}:
                    continue
                flt_targets.append(tg)
            health_items = compute_target_health(
                exposures,
                targets=flt_targets if not any(filters.get(k) for k in ("state", "priority", "severity", "kev", "overdue", "type", "pi", "sprint")) else None,
                taxonomy=dataset.taxonomy,
            )
            hnode = secops_app_health_node()
            hnode["health_items"] = health_items
            hnode["title"] = title or caption or ""
            hnode["scope"] = scope
            return [hnode]

        if view == "matrix":
            return build_matrix_nodes(
                exposures,
                link_resolver=link_resolver,
                title=title,
                caption=caption,
                extra_classes=extra_classes,
                interactive=interactive,
                table_id=table_id,
            )

        if view == "active-findings":
            non_state_filters = dict(filters)
            non_state_filters.pop("state", None)
            try:
                base_filtered = filter_exposures(
                    dataset.exposures,
                    non_state_filters,
                    query_expr=self.options.get("query"),
                    custom_functions=custom_funcs,
                    taxonomy=dataset.taxonomy,
                )
            except QueryError as exc:
                raise self.error(f"Invalid :query: expression: {exc}") from exc

            findings = compute_active_findings(
                base_filtered,
                state_filter=filters.get("state"),
                taxonomy=dataset.taxonomy,
            )
            item_urls: Dict[str, str] = {}
            for f in findings:
                it = f.item
                url_info = link_resolver.resolve_url_or_xlink(it.url) if it.url else None
                if url_info is None and (it.item_type == "cve" or (it.cve_ids and it.item_id.upper() == it.cve_ids[0])):
                    url_info = link_resolver.resolve_cve(it.item_id)
                if url_info is not None:
                    item_urls[it.item_id] = url_info[0]

            af_node = secops_active_findings_node()
            af_node["findings"] = findings
            af_node["group_by"] = (self.options.get("group-by") or "type-kev").strip().lower()
            af_node["title"] = title or caption or ""
            af_node["item_urls"] = item_urls
            af_node["scope"] = scope
            af_node["interactive"] = interactive
            return [af_node]

        if view == "summary":
            metrics = compute_summary_metrics(
                exposures,
                group_by=group_by,
                taxonomy=dataset.taxonomy,
            )
            snode = secops_summary_node()
            snode["metrics"] = metrics
            snode["title"] = title or caption or ""
            return [snode]

        # view == "timeline"
        show_bands = _parse_bool_opt(self.options.get("show-calendar-bands"), True)
        use_puml = False
        if renderer_opt == "plantuml":
            if not can_use_roadmap_plantuml(app):
                raise self.error(
                    "doxtr-secops :renderer: plantuml requires both 'doxtr-roadmap' "
                    "and 'sphinxcontrib.plantuml' in extensions."
                )
            use_puml = True
        elif renderer_opt == "auto":
            use_puml = can_use_roadmap_plantuml(app)

        tl_title = title or caption or "Security Remediation Timeline"
        if use_puml:
            return build_roadmap_puml_nodes(
                app,
                env,
                exposures,
                group_by=group_by,
                title=tl_title,
                scale=(self.options.get("scale") or "weekly").strip().lower(),
                period_entries=dataset.period_entries,
                show_calendar_bands=show_bands,
                link_resolver=link_resolver,
                today=dataset.today,
                caption=caption,
                taxonomy=dataset.taxonomy,
            )

        tl_node = secops_timeline_svg_node()
        tl_node["exposures"] = exposures
        tl_node["group_by"] = group_by
        tl_node["title"] = tl_title
        tl_node["period_entries"] = dataset.period_entries
        tl_node["show_calendar_bands"] = show_bands
        tl_node["today"] = dataset.today
        tl_node["taxonomy"] = dataset.taxonomy
        return [tl_node]


class SecopsTableDirective(SecopsViewDirective):
    """Shorthand ``.. secops-table::`` directive."""

    default_view = "table"


class SecopsMatrixDirective(SecopsViewDirective):
    """Shorthand ``.. secops-matrix::`` directive."""

    default_view = "matrix"


class SecopsSummaryDirective(SecopsViewDirective):
    """Shorthand ``.. secops-summary::`` directive."""

    default_view = "summary"


class SecopsTimelineDirective(SecopsViewDirective):
    """Shorthand ``.. secops-timeline::`` directive."""

    default_view = "timeline"


class SecopsTopActionsDirective(SecopsViewDirective):
    """Shorthand ``.. secops-top-actions::`` directive."""

    default_view = "top-actions"


class SecopsAppHealthDirective(SecopsViewDirective):
    """Shorthand ``.. secops-app-health::`` directive."""

    default_view = "app-health"


class SecopsActiveFindingsDirective(SecopsViewDirective):
    """Shorthand ``.. secops-active-findings::`` directive."""

    default_view = "active-findings"


class SecopsFilterBarDirective(Directive):
    """Offline cascading SAFe pill filter bar syncing scoped secops views on a page."""

    required_arguments = 0
    optional_arguments = 1
    final_argument_whitespace = True
    has_content = False

    option_spec = {
        "facets": directives.unchanged,
        "scope": directives.unchanged,
        "class": directives.class_option,
    }

    def run(self) -> List[nodes.Node]:
        title = self.arguments[0].strip() if self.arguments else ""
        facets = (self.options.get("facets") or "vs,art,team,target,priority,state,pi").strip()
        scope = (self.options.get("scope") or "default").strip() or "default"
        fnode = secops_filter_bar_node()
        fnode["title"] = title
        fnode["facets"] = facets
        fnode["scope"] = scope
        fnode["classes"] = list(self.options.get("class") or [])
        return [fnode]


def _parse_metric_kwargs(raw: str) -> Dict[str, Optional[str]]:
    out: Dict[str, Optional[str]] = {}
    if not raw or not raw.strip():
        return out
    for part in raw.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        out[k.strip().lower()] = v.strip()
    return out


def _try_get_or_load_dataset(env: Any) -> Optional[SecopsDataset]:
    cache = getattr(env, "_doxtr_secops_cache", None)
    if isinstance(cache, dict) and cache:
        return next(iter(cache.values()))
    config = getattr(env, "config", None)
    if config is not None and (
        getattr(config, "doxtr_secops_source", None)
        or getattr(config, "doxtr_secops_targets", None)
        or getattr(config, "doxtr_secops_config", None)
        or find_secops_config(Path(str(getattr(env, "srcdir", "."))).resolve()) is not None
    ):
        try:
            return _resolve_and_load_dataset(env)
        except Exception:
            return None
    return None


def secops_role(
    name: str,
    rawtext: str,
    text: str,
    lineno: int,
    inliner: Any,
    options: Optional[Dict[str, Any]] = None,
    content: Optional[List[str]] = None,
) -> Tuple[List[nodes.Node], List[nodes.system_message]]:
    """Inline ``:secops:`` role for live security metrics and CVE/item references."""
    env = getattr(inliner.document.settings, "env", None)
    app = _get_sphinx_app(env) if env is not None else None
    config = getattr(env, "config", None) if env is not None else None

    target_text = (text or "").strip()
    link_resolver = SecopsLinkResolver(
        app,
        cve_url_template=getattr(config, "doxtr_secops_cve_url_template", DEFAULT_CVE_URL_TEMPLATE),
        ticket_url_template=getattr(config, "doxtr_secops_ticket_url_template", ""),
    )

    m_metric = _METRIC_ROLE_RE.match(target_text)
    if m_metric:
        metric_name = m_metric.group(1)
        flt = _parse_metric_kwargs(m_metric.group(2) or "")
        dataset = _try_get_or_load_dataset(env) if env is not None else None
        if dataset is None:
            return [nodes.literal("", target_text)], []
        filtered = filter_exposures(dataset.exposures, flt, taxonomy=dataset.taxonomy)
        metrics = compute_summary_metrics(filtered, group_by="none", taxonomy=dataset.taxonomy)
        ov = metrics.overall
        val = getattr(ov, metric_name, None)
        if metric_name == "closed_ratio":
            display = f"{round(ov.closed_ratio * 100)}%"
        elif val is None:
            display = "—"
        elif metric_name.endswith("_days") and not float(val).is_integer():
            display = f"{val:.1f}"
        else:
            display = str(val)
        return [nodes.strong("", display, classes=["doxtr-secops-inline-metric"])], []

    dataset = _try_get_or_load_dataset(env) if env is not None else None
    item_id = target_text[5:].strip() if target_text.lower().startswith("item:") else target_text

    # Check if item exists in loaded dataset
    if dataset is not None and item_id in dataset.items:
        item = dataset.items[item_id]
        exps = [e for e in dataset.exposures if e.item.item_id == item_id]
        open_cnt = sum(1 for e in exps if e.state_bucket == "open")
        closed_cnt = sum(1 for e in exps if e.state_bucket == "closed")

        url_info = link_resolver.resolve_url_or_xlink(item.url) if item.url else None
        if url_info is None and (item.item_type == "cve" or CVE_ID_RE.match(item.item_id)):
            url_info = link_resolver.resolve_cve(item.item_id)

        out_nodes: List[nodes.Node] = []
        if url_info is not None:
            ref = nodes.reference(refuri=url_info[0], internal=False)
            ref += nodes.literal("", item.item_id)
            out_nodes.append(ref)
        else:
            out_nodes.append(nodes.literal("", item.item_id))
        out_nodes.append(
            nodes.inline(
                "",
                f" ({item.severity.upper()}, open: {open_cnt}, closed: {closed_cnt})",
                classes=["doxtr-secops-inline-status"],
            )
        )
        return out_nodes, []

    # Fallback: resolve standalone CVE ID
    if CVE_ID_RE.match(item_id):
        cve_info = link_resolver.resolve_cve(item_id)
        if cve_info is not None:
            ref = nodes.reference(refuri=cve_info[0], internal=False)
            ref += nodes.literal("", item_id.upper())
            return [ref], []

    return [nodes.literal("", target_text)], []
