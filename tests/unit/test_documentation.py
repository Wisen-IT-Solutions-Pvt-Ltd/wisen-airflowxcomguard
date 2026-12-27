"""The examples must run, and the code in the documentation must be valid."""

import ast
import os
import re
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path

import pytest

from wisen_airflowxcomguard.rules import RULE_PURPOSES

ROOT = Path(__file__).parents[2]
EXAMPLES = sorted((ROOT / "examples").glob("*.py"))
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
NEEDS = {"dataframe_validation": "pandas", "numpy_validation": "numpy", "test_my_dag": "pytest"}


@pytest.mark.parametrize("file", EXAMPLES, ids=lambda file: file.stem)
def test_example(file):
    if file.stem == "taskflow_dag":
        pytest.skip("needs Airflow, see tests/airflow")
    if not find_spec(NEEDS.get(file.stem, "json")):
        pytest.skip(f"needs {NEEDS[file.stem]}")
    command = [sys.executable, *(["-m", "pytest"] if file.stem == "test_my_dag" else []), str(file)]
    environment = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONIOENCODING": "utf-8"}
    done = subprocess.run(command, capture_output=True, env=environment, check=False)
    assert done.returncode == 0, done.stderr.decode()
    assert done.stdout and b"example-secret" not in done.stdout


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.stem)
def test_page(page):
    text = page.read_text(encoding="utf-8")
    for block in re.findall(r"```python\n(.*?)```", text, flags=re.S):
        ast.parse(block)
    for link in re.findall(r"\]\((?!https?:|mailto:|#)([^)#]+)", text):
        assert (page.parent / link).exists(), link
    prefix = "https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/"
    for link in re.findall(re.escape(prefix) + r"(?:blob|tree)/main/([^)\s\"#]+)", text):
        assert (ROOT / link).exists(), link


def test_all_rules_are_documented():
    text = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    missing = [rule for rule in RULE_PURPOSES if f"`{rule}`" not in text]
    assert not missing
