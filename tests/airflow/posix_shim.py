"""Stand-ins for POSIX-only modules so an Airflow *API server* can run on Windows for tests.

Airflow does not support Windows. These stubs are only for the test harness: they let the real
REST API code start against a throw-away SQLite database. On Linux and macOS ``install()`` does
nothing.
"""

from __future__ import annotations

import concurrent.futures.thread  # noqa: F401  (must load before register_at_fork is stubbed)
import logging  # noqa: F401
import os
import random  # noqa: F401
import signal
import sys
import types


def _no_terminal(*args: object) -> int:
    raise OSError("no terminal")


def install() -> None:
    if os.name != "nt":
        return
    for name, attrs in {
        "fcntl": {
            "LOCK_SH": 1,
            "LOCK_EX": 2,
            "LOCK_NB": 4,
            "LOCK_UN": 8,
            "F_GETFL": 3,
            "F_SETFL": 4,
            "F_SETFD": 2,
            "FD_CLOEXEC": 1,
            "flock": lambda *a: None,
            "fcntl": lambda *a: 0,
            "ioctl": _no_terminal,
        },
        "pty": {"openpty": lambda: (0, 0)},
        "termios": {
            "tcgetattr": lambda *a: [],
            "tcsetattr": lambda *a: None,
            "TCSADRAIN": 1,
            "TIOCGWINSZ": 0,
        },
        "tty": {"setraw": lambda *a: None},
        "pwd": {"getpwuid": lambda *a: types.SimpleNamespace(pw_name="airflow", pw_uid=0)},
        "grp": {"getgrgid": lambda *a: types.SimpleNamespace(gr_name="airflow")},
        "resource": {"RUSAGE_SELF": 0, "RUSAGE_CHILDREN": -1, "getrusage": lambda *a: None},
    }.items():
        if name not in sys.modules:
            module = types.ModuleType(name)
            module.__dict__.update(attrs)
            sys.modules[name] = module
    for number, name in enumerate(("SIGKILL", "SIGUSR1", "SIGUSR2", "SIGALRM", "SIGCHLD"), 40):
        if not hasattr(signal, name):
            setattr(signal, name, number)
    if not hasattr(os, "register_at_fork"):
        os.register_at_fork = lambda **kwargs: None  # type: ignore[attr-defined]
    set_inheritable = os.set_inheritable

    def tolerant_set_inheritable(fd: int, inheritable: bool) -> None:
        # Socket handles are not file descriptors on Windows; no child process needs them here.
        try:
            set_inheritable(fd, inheritable)
        except OSError:
            return

    os.set_inheritable = tolerant_set_inheritable
    for name in ("getuid", "geteuid", "getgid"):
        if not hasattr(os, name):
            setattr(os, name, lambda: 0)
