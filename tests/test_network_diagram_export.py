"""Network Diagram export builder (app/static/js/network_diagram_export.js).

The builder is plain JavaScript with Node tests in
tests/js/network_diagram_export.test.js; this runs them when Node is installed.
"""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
JS = ROOT / "app" / "static" / "js"


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_export_builder_node_tests_pass():
    result = subprocess.run(
        [
            "node",
            "--test",
            str(ROOT / "tests" / "js" / "network_diagram_export.test.js"),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
@pytest.mark.parametrize("name", ["network_diagram.js", "network_diagram_export.js"])
def test_diagram_scripts_parse(name):
    subprocess.run(["node", "--check", str(JS / name)], check=True, timeout=60)


def test_export_builder_uses_no_html_sinks():
    """The page's drawing code builds DOM with textContent; keep the export
    module free of innerHTML and document.write too."""
    src = (JS / "network_diagram_export.js").read_text(encoding="utf-8")
    page = (JS / "network_diagram.js").read_text(encoding="utf-8")
    for text in (src, page):
        assert not re.search(r"\.(inner|outer)HTML\s*=", text)
        assert "insertAdjacentHTML" not in text
        assert "document.write" not in text
        assert not re.search(r"\beval\(", text)


def _css_rules(css):
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
    return re.findall(r"([^{}]+)\{([^{}]*)\}", css)


def test_hidden_panels_stay_hidden():
    """A rule that sets display on a panel the page starts with `hidden`
    beats the attribute, so the panel shows on load (the Export menu did).
    Every such class needs its own `[hidden] { display: none }` rule."""
    html = (ROOT / "app" / "templates" / "network_diagram.html").read_text(
        encoding="utf-8"
    )
    rules = _css_rules(
        (ROOT / "app" / "static" / "css" / "style.css").read_text(encoding="utf-8")
    )
    hidden_classes = set()
    for tag in re.findall(r"<[a-z]+[^>]*\shidden[\s>/][^>]*>?", html):
        m = re.search(r'class="([^"]+)"', tag)
        if m:
            hidden_classes.update(m.group(1).split())
    assert "nd-export-panel" in hidden_classes
    for cls in hidden_classes:
        sets_display = any(
            re.search(rf"\.{re.escape(cls)}(?![\w-])(?!\[hidden\])", sel)
            and re.search(r"(^|;)\s*display\s*:", body)
            for sel, body in rules
        )
        if not sets_display:
            continue
        assert any(
            f".{cls}[hidden]" in sel and re.search(r"display\s*:\s*none", body)
            for sel, body in rules
        ), f".{cls} sets display but has no [hidden] rule"


def test_export_menu_never_opens_while_export_is_disabled():
    page = (JS / "network_diagram.js").read_text(encoding="utf-8")
    body = page.split("function toggleExport(open) {", 1)[1].split("\n  }\n", 1)[0]
    assert '$("ndExport").disabled' in body
