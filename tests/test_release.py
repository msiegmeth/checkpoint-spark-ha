"""Release article parser (minimal page in the structure of Check Point's SK pages)."""

import json

from custom_components.checkpoint_spark import release

_SOLUTION = (
    "<p>Last updated on 12 November 2026:</p><table><tr><td><strong>Latest / General Availability (GA) "
    "Firmware</strong></td><td><a href=\"https://example.invalid/sk1\">R81.10.17</a>&nbsp;<b>Build 996005005</b>"
    ". Includes fixes.</td></tr><tr><td><strong>Recommended Firmware*</strong></td><td>"
    "<a href=\"https://example.invalid/sk1\">R81.10.17</a>&nbsp;<b>Build 996004983</b></td></tr></table>"
    "<p><strong>General Availability (GA) Firmware - </strong>Check Point feature-complete firmware</p>"
)


def _page(solution: str = _SOLUTION) -> str:
    data = {"props": {"pageProps": {"data": {"id": "sk179615", "solution": solution, "lastModified": "2026-12-01"}}}}
    return (
        "<html><body><div>rendered</div>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(data)}</script></body></html>'
    )


def test_parse_image():
    assert release.parse_image("R81_996005005_10_17") == {
        "version": "R81.10.17", "build": "996005005", "line": "R81.10"}
    assert release.parse_image("R82_998002843_00_11")["line"] == "R82.00"
    assert release.parse_image("garbage") is None
    assert release.parse_image(None) is None


def test_sk_for_line():
    assert release.sk_for_line("R81.10") == "sk179615"
    assert release.sk_for_line("R82.00") == "sk183406"
    assert release.sk_for_line("R80.20") is None


def test_parse_release_page():
    out = release.parse_release_page(_page())
    assert out["ga"] == {"version": "R81.10.17", "build": "996005005"}
    assert out["recommended"] == {"version": "R81.10.17", "build": "996004983"}
    assert out["last_modified"] == "2026-12-01"


def test_parse_release_page_without_ga_row():
    assert release.parse_release_page(_page("<p>nothing here</p>")) == {}
    assert release.parse_release_page("<html>no embedded data</html>") == {}
