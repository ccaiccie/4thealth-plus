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
