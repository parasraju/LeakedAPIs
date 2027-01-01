
"""Offline markup regression tests for the docs search (issue #40)."""
from pathlib import Path

HTML = (
    Path(__file__).resolve().parents[1]
    / "api" / "dashboard" / "templates" / "dashboard.html"
).read_text(encoding="utf-8")


def function_source(name):
    start = HTML.index(f"function {name}(")
    depth = 0
    for i in range(HTML.index("{", start), len(HTML)):
        depth += {"{": 1, "}": -1}.get(HTML[i], 0)
        if depth == 0:
            return HTML[start:i + 1]
    raise AssertionError(f"{name} is not closed")


def test_search_controls_are_present_and_accessible():
    assert 'aria-label="Search documentation"' in HTML
    assert 'onclick="clearDocsSearch()"' in HTML
    assert 'id="docs-search-status"' in HTML
    assert 'aria-live="polite"' in HTML


def test_matching_trims_and_ignores_case():
    body = function_source("filterDocs")
    assert ".value.trim().toLowerCase()" in body
    assert "innerText.toLowerCase()" in body
    assert ":not(#docs-empty-state)" in body
    assert "`${count} of ${cards.length} sections found`" in body


def test_no_match_message_is_inserted_as_text():
    body = function_source("filterDocs")
    assert "No documentation found" in body
    assert "emptyState.textContent" in body
    assert "innerHTML" not in body


def test_reset_clears_input_and_refilters():
    body = function_source("clearDocsSearch")
    assert "input.value = ''" in body
    assert "filterDocs()" in body
