import textwrap

import pytest

from wisen_airflowxcomguard import XComConfigurationError
from wisen_airflowxcomguard.lint import lint_paths, lint_source


def check(source):
    found = lint_source(textwrap.dedent(source), "dag.py")
    return [(x.line, x.rule_id.removeprefix("XCOM_")) for x in found]


def test_risky_returns():
    assert check(
        """
        @task
        def a():
            df = pd.read_csv("x")
            return df

        @task(retries=2)
        def b():
            return {"rows": cursor.fetchall(), "n": 1}

        @task.docker(image="x")
        def c():
            yield 1

        @airflow.decorators.task
        async def d():
            return (x for x in [])

        @task
        def e(flag):
            if flag:
                return open("x")
            return [lambda: 1, b"x", map(str, [])] if flag else path.read_bytes()
        """
    ) == [
        (5, "DATAFRAME_DETECTED"),
        (9, "PAYLOAD_WARNING"),
        (13, "GENERATOR_DETECTED"),
        (17, "GENERATOR_DETECTED"),
        (22, "FILE_HANDLE_DETECTED"),
        (23, "GENERATOR_DETECTED"),
        (23, "SERIALIZATION_FAILED"),
        (23, "UNSUPPORTED_TYPE"),
        (23, "UNSUPPORTED_TYPE"),
    ]


def test_pushes_and_decorator_order():
    assert check(
        """
        def plain(ti):
            ti.xcom_push(key="a", value=hook.get_records("x"))
            context["ti"].xcom_push("b", requests.get("x").json())
            ti.xcom_push(key="c", value=1)

        @guard_xcom
        @task
        def wrong():
            return 1
        """
    ) == [(3, "PAYLOAD_WARNING"), (4, "PAYLOAD_WARNING"), (7, "DECORATOR_ORDER")]


def test_accepted_code():
    assert (
        check(
            """
            def helper():
                return pd.DataFrame()

            @task(do_xcom_push=False)
            def no_push():
                return pd.DataFrame()

            @task
            @guard_xcom(max_bytes="48KiB")
            def good():
                df = pd.read_csv("x")

                def inner():
                    yield 1
                    return df

                df = write(df)
                return {"uri": df, "rows": len(df)}

            @task
            def ignored():
                return requests.get("x").json()  # xcomguard: ignore

            @task
            def loop(x):
                x = x
                return x
            """
        )
        == []
    )


def test_files(tmp_path):
    (tmp_path / "dags" / "__pycache__").mkdir(parents=True)
    (tmp_path / "dags" / "a.py").write_text("@task\ndef a():\n    return b'x'\n")
    (tmp_path / "dags" / "broken.py").write_text("def (")
    (tmp_path / "dags" / "__pycache__" / "b.py").write_text("def (")
    findings, count = lint_paths([tmp_path / "dags"])
    assert count == 2
    assert [x.rule_id for x in findings] == ["XCOM_UNSUPPORTED_TYPE", "XCOM_LINT_SYNTAX"]
    with pytest.raises(XComConfigurationError):
        lint_paths([tmp_path / "missing"])
