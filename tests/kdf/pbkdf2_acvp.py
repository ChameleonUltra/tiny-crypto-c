# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Replay the complete NIST ACVP PBKDF 1.0 group in one munit process."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from munit_runner import run_reader


def group(path):
    document = json.loads(path.read_text(encoding="utf-8"))
    if (document["algorithm"], document["revision"], document["vsId"]) != ("PBKDF", "1.0", 0):
        raise ValueError(f"Unexpected PBKDF document: {path}")
    [cases] = document["testGroups"]
    if cases["tgId"] != 1 or [t["tcId"] for t in cases["tests"]] != list(range(1, 51)):
        raise ValueError(f"Incomplete PBKDF group: {path}")
    return cases


def records(root):
    prompt = group(root / "prompt.json")
    answers = group(root / "expectedResults.json")
    if (prompt["testType"], prompt["hmacAlg"]) != ("AFT", "SHA2-224"):
        raise ValueError("Unexpected PBKDF group")
    for test, answer in zip(prompt["tests"], answers["tests"]):
        password = test["password"].encode("ascii").hex()
        salt = bytes.fromhex(test["salt"]).hex()
        key = bytes.fromhex(answer["derivedKey"])
        iterations = test["iterationCount"]
        if not 1 <= iterations <= 10000 or test["keyLen"] != len(key) * 8:
            raise ValueError(f"Invalid PBKDF parameters for case {test['tcId']}")
        yield f"{iterations} {password} {salt} {key.hex()}\n"


if __name__ == "__main__":
    reader, corpus = sys.argv[1:]
    data = "".join(records(Path(corpus))).encode("ascii")
    run_reader([reader, "--acvp"], input_bytes=data)
