"""Tests for component parsing and PEP-440 / SemVer / vendor version range matching."""

from __future__ import annotations

from doxtr_secops.versions import (
    parse_affected_components,
    parse_affected_versions,
    parse_component_specs,
    version_matches_expression,
)


def test_parse_component_specs():
    specs = parse_component_specs("nginx:1.25.3;openssl:3.2.1, spring-framework;pingfederate@11.2.0")
    assert len(specs) == 4
    assert specs[0].name == "nginx"
    assert specs[0].version == "1.25.3"
    assert specs[1].name == "openssl"
    assert specs[1].version == "3.2.1"
    assert specs[2].name == "spring-framework"
    assert specs[2].version is None
    assert specs[3].name == "pingfederate"
    assert specs[3].version == "11.2.0"


def test_parse_affected_components_deduplicates():
    comps = parse_affected_components("nginx; OpenSSL, nginx, spring-framework")
    assert comps == ("nginx", "OpenSSL", "spring-framework")


def test_parse_affected_versions_scoped_and_global():
    scoped = parse_affected_versions("nginx:<1.25.4;openssl:>=3.0,<3.2.2", ["nginx", "openssl"])
    assert scoped == {"nginx": "<1.25.4", "openssl": ">=3.0,<3.2.2"}

    global_expr = parse_affected_versions(">=1.20,<1.25.4 || >=1.26,<1.26.2", ["nginx"])
    assert global_expr == {"*": ">=1.20,<1.25.4 || >=1.26,<1.26.2"}


def test_pep440_and_wildcard_matching():
    assert version_matches_expression("1.25.3", ">=1.20,<1.25.4") is True
    assert version_matches_expression("1.25.4", ">=1.20,<1.25.4") is False
    assert version_matches_expression("1.25.3", "1.25.x") is True
    assert version_matches_expression("1.26.0", "1.25.*") is False
    assert version_matches_expression("2.0.1", ">=1.0,<1.2 || >=2.0,<2.1") is True
    assert version_matches_expression("2.1.0", ">=1.0,<1.2 || >=2.0,<2.1") is False
    assert version_matches_expression("1.25.3", ">=1.20 <1.25.4") is True
    assert version_matches_expression("1.25.3a1", "<1.25.4") is True


def test_unversioned_and_blank_expr():
    assert version_matches_expression(None, "<1.25.4") is True
    assert version_matches_expression("", "<1.25.4") is True
    assert version_matches_expression("1.25.3", "") is True


def test_vendor_and_distro_fallback_versions():
    assert version_matches_expression("11.2.0-p1", "<11.2.1") is True
    assert version_matches_expression("11.2.2-p0", "<11.2.1") is False
    assert version_matches_expression("1:1.25.3-1ubuntu1", "<1:1.25.4-0") is True
    assert version_matches_expression("1:1.25.5-1ubuntu1", "<1:1.25.4-0") is False
    assert version_matches_expression("2.4.58-r0", ">=2.4.50-r0,<2.4.59-r0") is True
    assert version_matches_expression("11.2.0-p1", "11.2.*") is True
