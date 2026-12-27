import io
import json
import subprocess
import sys
import types

import pytest

from wisen_airflowxcomguard import __version__, cli


@pytest.fixture
def run(capsys, monkeypatch):
    def call(*args, stdin=None):
        if stdin is not None:
            stream = types.SimpleNamespace(buffer=io.BytesIO(stdin))
            monkeypatch.setattr(sys, "stdin", stream)
        try:
            code = cli.main([str(x) for x in args])
        except SystemExit as error:
            code = error.code
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return call


@pytest.fixture
def files(tmp_path):
    (tmp_path / "ok.json").write_text('{"status": "processed", "note": "日本"}', encoding="utf-8")
    (tmp_path / "big.json").write_text(json.dumps({"records": list(range(20_000))}))
    (tmp_path / "secret.json").write_text('{"api_key": "hunter2"}')
    return tmp_path


def test_inspect_and_validate(run, files):
    assert run("inspect", "ok.json")[0] == 0
    code, out, _ = run("inspect", "big.json")
    assert code == 0 and "XCOM_PAYLOAD_TOO_LARGE" in out
    assert run("inspect", "big.json", "--fail-on", "error")[0] == 1
    assert run("inspect", "big.json", "--mode", "strict")[0] == 0
    assert run("validate", "big.json")[0] == 1
    assert run("validate", "big.json", "--mode", "strict")[0] == 1
    assert run("validate", "big.json", "--mode", "warn")[0] == 0
    assert run("validate", "big.json", "--max-bytes", "1MiB")[0] == 0
    assert run("validate", "ok.json", "--policy", "metadata-only")[0] == 0


def test_formats(run, files):
    _, out, _ = run("inspect", "big.json", "--format", "json", "--serializer", "json")
    data = json.loads(out)
    assert (data["status"], data["serializer"]) == ("invalid", "json")
    assert data["size_bytes"] == len((files / "big.json").read_bytes())
    assert run("inspect", "big.json", "--format", "markdown")[1].startswith("## XCom")
    out = run("inspect", "big.json", "--breakdown", "--verbose", "--top", "1")[1]
    assert "Largest contributor: $.records" in out and "nodes: 20002" in out
    assert run("inspect", "big.json", "--output", "report.txt")[1] == ""
    assert "XCOM_PAYLOAD_TOO_LARGE" in (files / "report.txt").read_text()
    assert run("inspect", "ok.json", "--output", "missing/report.txt")[0] == 2


def test_secrets_and_rules(run, files):
    out = run("inspect", "secret.json", "--detect-secrets")[1]
    assert "XCOM_POTENTIAL_SECRET" in out and "hunter2" not in out
    assert "SECRET" not in run("inspect", "secret.json", "--no-detect-secrets")[1]
    assert run("inspect", "secret.json", "--fail-on", "XCOM_POTENTIAL_SECRET")[0] == 1
    assert run("inspect", "secret.json", "--fail-on", "warning")[0] == 1
    args = ("--fail-on", "warning", "--disable-rule", "XCOM_POTENTIAL_SECRET")
    assert run("inspect", "secret.json", *args)[0] == 0


@pytest.mark.parametrize(
    "stdin", [b'{"a": 1}', '\ufeff{"a": 1}'.encode(), '{"a": 1}'.encode("utf-16")]
)
def test_standard_input(run, stdin):
    code, out, _ = run("inspect", "-", "--format", "json", stdin=stdin)
    assert code == 0 and json.loads(out)["size_bytes"] == 8


@pytest.mark.parametrize("stdin", [b"", b"{", b"\xff\xfe\xff", b"[" * 200_000, b"9" * 5000])
def test_invalid_input(run, stdin):
    code, out, err = run("inspect", "-", stdin=stdin)
    if code == 0:  # Python versions without a limit for integers
        assert stdin.startswith(b"9")
        return
    assert (code, out) == (3, "") and err.startswith("xcomguard: error:")


def test_input_limits_and_usage(run, files):
    assert run("inspect", "missing.json")[0] == 3
    code, _, err = run("inspect", "big.json", "--max-input-bytes", "1KiB")
    assert code == 3 and "larger than 1 KiB" in err
    for args in (
        (),
        ("inspect",),
        ("inspect", "ok.json", "--max-bytes", "many"),
        ("inspect", "ok.json", "--max-depth", "0"),
        ("inspect", "ok.json", "--fail-on", "x"),
        ("inspect", "ok.json", "--fail-on", "XCOM_X"),
        ("inspect", "ok.json", "--policy", "x"),
        ("inspect", "ok.json", "--warning-bytes", "2MiB"),
        ("audit",),
        ("audit", "--base-url", "http://127.0.0.1:9"),
    ):
        assert run(*args)[0] == 2, args


def test_configuration_precedence(run, files, monkeypatch):
    def limit(*args):
        return json.loads(run("inspect", "ok.json", "--format", "json", *args)[1])["max_bytes"]

    assert limit() == 48 * 1024
    (files / "xcomguard.toml").write_text('[guard]\nmax_bytes = "1KiB"\n')
    assert limit() == 1024
    monkeypatch.setenv("XCOMGUARD_MAX_BYTES", "2KiB")
    assert limit() == 2048
    assert limit("--max-bytes", "3KiB") == 3072


def test_lists_and_doctor(run, monkeypatch):
    assert "XCOM_CIRCULAR_REFERENCE" in run("rules")[1]
    assert len(json.loads(run("rules", "--format", "json")[1])) >= 20
    assert "metadata\\_only" in run("policies", "--format", "markdown")[1]
    monkeypatch.setenv("XCOMGUARD_AIRFLOW_TOKEN", "hunter2")
    code, out, _ = run("doctor")
    assert code == 0 and __version__ in out and "hunter2" not in out and "TOKEN" not in out
    monkeypatch.setenv("XCOMGUARD_MODE", "x")
    assert run("doctor")[0] == 2
    assert run("--version")[1].strip() == f"xcomguard {__version__}"


def test_audit(run, files):
    rows = [{"dag_id": "d", "task_id": "t", "key": "k", "size_bytes": 10**6, "value": "hunter2"}]
    (files / "xcom.json").write_text(json.dumps(rows))
    code, out, _ = run("audit", "--snapshot", "xcom.json")
    assert code == 0 and "XCOM_AUDIT_LARGE_ENTRY" in out and "hunter2" not in out
    assert run("audit", "--snapshot", "xcom.json", "--fail-on", "error")[0] == 1
    assert run("audit", "--snapshot", "ok.json")[0] == 3
    remote = ("audit", "--base-url", "http://127.0.0.1:9", "--dag-id", "a", "--run-id", "b")
    assert run(*remote)[0] == 4


def test_lint(run, files):
    (files / "dag.py").write_text("@task\ndef a():\n    return x.fetchall()\n")
    code, out, _ = run("lint", "dag.py")
    assert code == 0 and "dag.py:3: WARNING XCOM_PAYLOAD_WARNING" in out
    assert run("lint", "dag.py", "--fail-on", "warning")[0] == 1
    assert json.loads(run("lint", ".", "--format", "json")[1])["files"] == 1
    assert "XCOM\\_PAYLOAD" in run("lint", ".", "--format", "markdown")[1]
    assert run("lint", "missing")[0] == 2


def test_unexpected_error(run, files, monkeypatch):
    def fail(args):
        raise RuntimeError("hunter2")

    monkeypatch.setitem(cli._COMMANDS, "inspect", fail)
    code, _, err = run("inspect", "ok.json")
    assert code == 5 and "RuntimeError" in err and "hunter2" not in err
    with pytest.raises(RuntimeError):
        run("inspect", "ok.json", "--verbose")


def test_color(run, files, monkeypatch):
    class Terminal(io.StringIO):
        encoding = "ascii"

        def isatty(self):
            return True

    terminal = Terminal()
    monkeypatch.setattr(sys, "stdout", terminal)
    cli.main(["inspect", "big.json"])
    assert "\x1b[31m[ERROR]\x1b[0m" in terminal.getvalue()
    terminal.truncate(0)
    cli.main(["inspect", "big.json", "--no-color"])
    assert "\x1b" not in terminal.getvalue()


def test_module_entry_point():
    code = f"import sys; sys.path[:] = {sys.path!r}; sys.argv = ['x', '--version']; "
    code += "import runpy; runpy.run_module('wisen_airflowxcomguard', run_name='__main__')"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert __version__ in done.stdout
