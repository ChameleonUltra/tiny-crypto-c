# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run fixture-driven munit suites."""
import subprocess


def run_reader(command, environment=None, *, echo=True, input_bytes=None, cwd=None, expected=1,
               expected_records=None):
    """Keep binary records byte-exact and return text diagnostics to all callers."""
    result = subprocess.run([str(arg) for arg in command], env=environment, cwd=cwd,
                            input=input_bytes, capture_output=True, text=input_bytes is None)
    if input_bytes is not None:
        result.stdout = result.stdout.decode(errors="replace")
        result.stderr = result.stderr.decode(errors="replace")
    summary = f"{expected} of {expected} (100%) tests successful, 0 (0%) test skipped."
    if result.returncode or summary not in result.stdout.splitlines():
        raise AssertionError(f"Reader failed or did not run its test: {command}\n"
                             f"{result.stdout}\n{result.stderr}")
    if expected_records is not None:
        # The suite summary counts test functions. Readers report how many
        # individual records reached their verdict checks.
        reports = [line for line in result.stdout.splitlines() if line.startswith("TC_RECORDS=")]
        if expected_records <= 0 or reports != [f"TC_RECORDS={expected_records}"]:
            raise AssertionError(f"Reader record count: expected {expected_records}, got "
                                 f"{reports!r} from {command}")
    if echo:
        print(result.stdout, end="", flush=True)
    return result


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        raise SystemExit("usage: munit_runner.py READER [ARGUMENT ...]")
    run_reader(sys.argv[1:])
