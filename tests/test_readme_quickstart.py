"""Execute the README quickstart and check its printed output.

The quickstart is the first code a new user runs, and the README prints
its expected output. This test extracts both blocks from README.md by
heading and marker (never by line number), runs the code in an isolated
subprocess against the source tree, and asserts the output matches what
the README itself prints, so the two cannot drift apart silently.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

FENCE_RE = re.compile(r"^```(\w*)\n(.*?)^```$", re.MULTILINE | re.DOTALL)


def _quickstart_blocks(readme_text: str) -> tuple[str, str]:
    """Return (python code, expected output) from the Quickstart section."""
    heading = re.search(r"^## Quickstart\s*$", readme_text, re.MULTILINE)
    assert heading, "README.md has no '## Quickstart' heading"
    rest = readme_text[heading.end():]
    next_heading = re.search(r"^## ", rest, re.MULTILINE)
    section = rest[: next_heading.start()] if next_heading else rest

    blocks = [(m.group(1), m.group(2), m.start()) for m in FENCE_RE.finditer(section)]
    code = next((body for lang, body, _ in blocks if lang == "python"), None)
    assert code, "README quickstart has no python code block"

    output_marker = section.find("\nOutput:")
    assert output_marker != -1, "README quickstart has no 'Output:' marker"
    expected = next(
        (body for lang, body, start in blocks if start > output_marker and lang in ("text", "")),
        None,
    )
    assert expected, "README quickstart has no expected output block after 'Output:'"
    return code, expected


def _assert_output_matches(actual: str, expected: str) -> None:
    assert actual.rstrip("\n") == expected.rstrip("\n"), (
        "README quickstart output does not match the output printed in README.md\n"
        f"--- expected (from README.md) ---\n{expected}"
        f"--- actual ---\n{actual}"
    )


def test_readme_quickstart_runs_and_matches_printed_output(tmp_path):
    code, expected = _quickstart_blocks((ROOT / "README.md").read_text(encoding="utf-8"))
    script = tmp_path / "quickstart.py"
    script.write_text(code, encoding="utf-8")

    env = dict(os.environ)
    # Run against the source tree, like the rest of the suite: no
    # installed wheel and no network needed.
    env["PYTHONPATH"] = str(ROOT) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    result = subprocess.run(
        [sys.executable, str(script)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, (
        f"README quickstart exited with {result.returncode}\n{result.stderr}"
    )
    _assert_output_matches(result.stdout, expected)


def test_tampered_expected_output_is_detected():
    _, expected = _quickstart_blocks((ROOT / "README.md").read_text(encoding="utf-8"))
    tampered = expected.replace("read_file -> allow", "read_file -> deny", 1)
    assert tampered != expected, "tamper target line not found in README output block"
    with pytest.raises(AssertionError, match="does not match"):
        _assert_output_matches(expected, tampered)
