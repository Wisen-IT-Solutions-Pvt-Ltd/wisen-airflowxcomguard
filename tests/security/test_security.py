"""Hostile payloads must neither run code nor leak values."""

import io
import json
import logging
import time

import pytest

from wisen_airflowxcomguard import XComGuard, XComPolicyViolation
from wisen_airflowxcomguard.redaction import CREDENTIAL_PATTERNS, format_key

SECRET = "hunter2-do-not-show"
TOKENS = {
    "private key": "-----BEGIN RSA PRIVATE KEY-----",
    "AWS access key": "AKIA" + "ABCDEFGHIJKLMNOP",
    "GitHub token": "ghp_" + "a" * 36,
    "Slack token": "xoxb-" + "1234567890-abc",
    "Google API key": "AIza" + "a" * 35,
    "JSON Web Token": "eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl",
    "authorization header": "Bearer abcdefghijkl",
    "URL with password": "postgresql://etl:pw@db/dw",
    "signed URL": "https://x/y?sig=abcdef",
}


def touched(*args, **kwargs):
    raise AssertionError("application code was executed")


class Hostile:
    """Every hook fails the test."""

    __repr__ = __str__ = __iter__ = __len__ = __bool__ = __hash__ = __eq__ = touched
    __reduce__ = __reduce_ex__ = __sizeof__ = __getstate__ = touched
    serialize = to_dict = property(touched)

    @property
    def __class__(self):
        touched()

    def __getattribute__(self, name):
        touched()


class HostileMeta(type):
    def __getattribute__(cls, name):
        touched()

    __instancecheck__ = __subclasscheck__ = touched


class HostileClass(metaclass=HostileMeta):
    pass


class HostileDict(dict):
    __iter__ = items = keys = values = get = __getitem__ = __len__ = __contains__ = touched
    __repr__ = __bool__ = touched


class HostileList(list):
    __iter__ = __getitem__ = __len__ = __repr__ = __bool__ = touched


class HostileText(str):
    __slots__ = ()
    __len__ = __getitem__ = __repr__ = __str__ = encode = __iter__ = touched


class HostileNumber(int):
    __repr__ = __str__ = __int__ = bit_length = __lt__ = __format__ = touched


@pytest.mark.parametrize("serializer", ["json", "airflow"])
def test_no_application_code_runs(serializer):
    guard = XComGuard(serializer=serializer, detect_secret_values=True)
    payload = [
        Hostile(),
        HostileClass,
        HostileClass(),
        HostileDict(a=HostileList([HostileNumber(5), HostileText("x")])),
        HostileText("long enough to be searched"),
    ]
    report = guard.inspect(payload)
    report.to_text(), report.to_json(), report.to_markdown(), report.breakdown(nested=True)
    assert report.metrics.nodes == 9
    assert "XCOM_RULE_ERROR" not in {x.rule_id for x in report.findings}


def test_generators_and_files_are_not_consumed():
    numbers = (n for n in range(3))
    text, data = io.StringIO("abc"), io.BytesIO(b"abc")
    XComGuard().inspect([numbers, text, data])
    assert (list(numbers), text.read(), data.read()) == ([0, 1, 2], "abc", b"abc")


def test_payload_is_not_changed():
    payload = {"a": [1, {"b": (1, 2)}], "token": SECRET}
    before = repr(payload)
    XComGuard().inspect(payload)
    assert repr(payload) == before


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "api_key",
        "apiKey",
        "API-KEY",
        "accessToken",
        "refresh_token",
        "db_password",
        "privateKey",
        "Authorization",
        "connection_string",
        "client_secret",
        "AWS_SECRET_ACCESS_KEY",
    ],
)
def test_sensitive_names(name):
    finding = XComGuard().inspect({name: SECRET}).findings[0]
    assert (finding.rule_id, finding.heuristic) == ("XCOM_POTENTIAL_SECRET", True)
    assert name in finding.path


@pytest.mark.parametrize(
    "payload",
    [
        {"password_reset_at": "x", "tokens_used": 5, "secretary": "x", "keyboard": "x"},
        {"password": None, "token": "", "secret": False, "api_key": "***"},
        {"primary_key": 5, "s3_key": "x", "tokenizer": "x"},
    ],
)
def test_harmless_names(payload):
    assert XComGuard().inspect(payload).findings == ()


@pytest.mark.parametrize("name", CREDENTIAL_PATTERNS)
def test_credential_formats(name):
    payload = {"note": TOKENS[name]}
    report = XComGuard(detect_secret_values=True).inspect(payload)
    assert [x.details["matched"] for x in report.findings] == [name]
    assert TOKENS[name] not in report.to_json()
    assert XComGuard().inspect(payload).findings == ()


def test_custom_patterns_and_allowlist():
    options = {"secret_key_patterns": ["^acme_"], "secret_value_patterns": [r"ACME-\d+"]}
    report = XComGuard(**options).inspect({"ACME_id": "x", "note": "number ACME-12345"})
    assert [x.path for x in report.findings] == ["$.ACME_id", "$.note"]
    payload = {"token": "a", "rows": [{"token": "b"}, {"api_key": "c"}]}
    allowed = XComGuard(secret_allowlist=["$.token", "$.rows[*].token"]).inspect(payload)
    assert [x.path for x in allowed.findings] == ["$.rows[1].api_key"]
    assert XComGuard(secret_allowlist=["TOKEN", "api_key"]).inspect(payload).findings == ()
    assert not XComGuard(detect_secrets=False).inspect(payload).findings


def test_values_never_appear(caplog):
    caplog.set_level(logging.DEBUG)
    payload = {
        "password": SECRET,
        "text": SECRET * 5000,
        "bytes": SECRET.encode() * 5000,
        "function": len,
        "items": [SECRET] * 20_000,
    }
    guard = XComGuard(mode="warn")
    report = guard.validate(payload)
    outputs = [report.to_text(), report.to_json(), report.to_markdown(), report.breakdown()]
    with pytest.raises(XComPolicyViolation) as caught:
        XComGuard(mode="strict").validate(payload)
    outputs += [str(caught.value), repr(caught.value), repr(report), caplog.text]
    assert not any(SECRET in text for text in outputs)


def test_keys_with_credentials_or_control_characters_are_masked():
    payload = {
        TOKENS["AWS access key"]: len,
        "x" * 500: len,
        "\x1b[2J\u202e'quote": len,
        "a.b": len,
        (SECRET, 1): 1,
    }
    report = XComGuard(serializer="json").inspect(payload)
    text = report.to_text() + report.breakdown() + report.to_markdown()
    assert TOKENS["AWS access key"] not in text and SECRET not in text
    assert "\x1b" not in text and "\u202e" not in text
    assert "$['a.b']" in text and "$[<redacted>]" in text
    assert format_key(b"x") == "[<bytes key>]"


def test_hostile_type_name():
    kind = type("\x1b[31mEvil\n" + "x" * 5000, (), {"__module__": "m"})
    text = XComGuard().inspect(kind()).to_text()
    assert "\x1b" not in text and len(text) < 2000


def test_reference_bomb_is_bounded():
    value = ["x"]
    for _ in range(18):
        value = [value] * 10
    started = time.perf_counter()
    report = XComGuard(max_nodes=100_000).inspect(value)
    assert not report.is_valid and not report.inspection_complete
    assert report.metrics.nodes <= 100_001
    assert time.perf_counter() - started < 10


def test_time_grows_linearly():
    def measure(count):
        payload = [{"id": i, "name": "abc"} for i in range(count)]
        guard = XComGuard()
        times = []
        for _ in range(5):
            started = time.perf_counter()
            guard.inspect(payload)
            times.append(time.perf_counter() - started)
        return min(times)

    assert measure(40_000) < 8 * 4 * measure(10_000)  # 4 times the data; quadratic would be 16


@pytest.mark.parametrize(
    "text", ["a" * 8192, "eyJ" * 2700, "a:" * 4000, "://" * 2700, "?sig" * 2000]
)
def test_patterns_are_fast(text):
    started = time.perf_counter()
    XComGuard(detect_secret_values=True).inspect([text] * 20)
    assert time.perf_counter() - started < 5


def test_long_text_is_measured_in_pieces():
    import tracemalloc

    text = "é" * 5_000_000
    tracemalloc.start()
    size = XComGuard(max_bytes="1GiB", serializer="json").inspect(text).size_bytes
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert size == 30_000_002
    assert peak < 3_000_000


def test_report_is_ascii_json():
    text = XComGuard().inspect({"日本": len}).to_json()
    assert text.isascii()
    json.loads(text)
