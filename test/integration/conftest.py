import collections
import os

import pytest

SERVICES_LOG = "/tmp/valkey-ldap.log"

# Only the end of the service log is attached to a failure report. The log is
# written by `docker compose logs -f` and can grow to gigabytes when a server
# crash-loops; reading it whole for every failed test exhausted the CI runner's
# memory.
LOG_TAIL_BYTES = 64 * 1024

# Upper bound for a single test, enforced by pytest-timeout.
TEST_TIMEOUT = 300

# Lines that start a crash report. When Valkey crashes under ASAN it can end
# up printing "AddressSanitizer:DEADLYSIGNAL" forever without any report, so
# that line counts too: the lines just before it show what was going on.
CRASH_MARKERS = (
    b"DEADLYSIGNAL",
    b"panicked at",
    b"ERROR: AddressSanitizer",
    # "=== REDIS BUG REPORT START" on Valkey 7.2 (and on later versions with
    # extended-redis-compatibility), "=== VALKEY BUG REPORT START" otherwise.
    b"BUG REPORT START",
    b"Guru Meditation",
)
CRASH_LINES_BEFORE = 80
CRASH_LINES_AFTER = 60
# The crash log can grow by gigabytes; never read more than this.
CRASH_SCAN_BYTES = 64 * 1024 * 1024


def _log_tail(path, max_bytes=LOG_TAIL_BYTES):
    try:
        with open(path, "rb") as log_file:
            size = log_file.seek(0, os.SEEK_END)
            log_file.seek(max(0, size - max_bytes))
            data = log_file.read()
    except OSError as ex:
        return f"(could not read {path}: {ex})"
    text = data.decode("utf-8", errors="replace")
    if size > max_bytes:
        # Drop the partial first line and say how much was left out.
        text = text.partition("\n")[2]
        text = f"(last {max_bytes // 1024} KiB of {size} bytes)\n" + text
    return text


def _first_crash(path):
    """Returns the lines around the first crash marker in the log, or None.

    Reads at most CRASH_SCAN_BYTES, keeps only a window of lines in memory and
    collapses repeated lines, so it stays fast however large the log is.
    """
    before = collections.deque(maxlen=CRASH_LINES_BEFORE)
    try:
        with open(path, "rb") as log_file:
            scanned = 0
            for line in log_file:
                scanned += len(line)
                if scanned > CRASH_SCAN_BYTES:
                    return None
                if any(marker in line for marker in CRASH_MARKERS):
                    after = [line]
                    for _ in range(CRASH_LINES_AFTER):
                        next_line = log_file.readline()
                        if not next_line:
                            break
                        after.append(next_line)
                    return _collapse_repeats(list(before) + after)
                before.append(line)
    except OSError:
        return None
    return None


def _collapse_repeats(lines):
    out = []
    previous, count = None, 0
    for line in lines + [None]:
        if line == previous:
            count += 1
            continue
        if previous is not None:
            text = previous.decode("utf-8", errors="replace").rstrip("\n")
            out.append(f"{text}   [repeated {count} times]" if count > 1 else text)
        previous, count = line, 1
    return "\n".join(out)


def pytest_collection_modifyitems(config, items):
    # Every test gets a time limit unless it sets its own.
    if not config.pluginmanager.hasplugin("timeout"):
        return
    for item in items:
        if item.get_closest_marker("timeout") is None:
            item.add_marker(pytest.mark.timeout(TEST_TIMEOUT))


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_makereport(item, call):
    # execute all other hooks to obtain the report object
    rep = yield

    # we only look at actual failing test calls, not setup/teardown
    if rep.when == "call" and rep.failed:
        crash = _first_crash(SERVICES_LOG)
        if crash is not None:
            rep.sections.append(("First crash in Valkey and LDAP Services Logs", crash))
        rep.sections.append(("Valkey and LDAP Services Logs", _log_tail(SERVICES_LOG)))

    return rep
