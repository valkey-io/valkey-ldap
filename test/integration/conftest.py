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

# Lines that start a crash report. When a server crashes, the end of the log
# can be nothing but repeated "AddressSanitizer:DEADLYSIGNAL" lines, so the
# first crash report is attached separately.
CRASH_MARKERS = (
    b"panicked at",
    b"ERROR: AddressSanitizer",
    # "=== REDIS BUG REPORT START" on Valkey 7.2 (and on later versions with
    # extended-redis-compatibility), "=== VALKEY BUG REPORT START" otherwise.
    b"BUG REPORT START",
    b"Guru Meditation",
)
CRASH_CONTEXT_LINES = 80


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


def _first_crash(path, context_lines=CRASH_CONTEXT_LINES):
    """Returns the first crash report in the log, or None. Reads line by line,
    so memory use does not depend on the size of the log."""
    try:
        with open(path, "rb") as log_file:
            for line in log_file:
                if any(marker in line for marker in CRASH_MARKERS):
                    lines = [line]
                    for _ in range(context_lines):
                        next_line = log_file.readline()
                        if not next_line:
                            break
                        lines.append(next_line)
                    return b"".join(lines).decode("utf-8", errors="replace")
    except OSError:
        return None
    return None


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
