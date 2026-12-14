# SPDX-License-Identifier: GPL-2.0-or-later
"""Read the feature registry, cmake/features.json.

cmake/Features.cmake declares the CMake options from the same file. The option
for a macro is TINY_CRYPTO_ followed by the macro name without TC_, so tools
map macros to options with option_name() and need no lookup table.
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "cmake" / "features.json"


def config_text():
    """Read rule sections in config.h order for source and documentation checks."""
    public = ROOT / "src" / "tiny_crypto"
    return re.sub(r'^#include "(config_\w+\.h)"$', lambda m: (public / m[1]).read_text(),
                  (public / "config.h").read_text(), flags=re.M)


def load():
    registry = json.loads(REGISTRY.read_text())
    for feature in registry["features"]:
        if "value_set" in feature:
            feature["values"] = registry["value_sets"][feature["value_set"]]
    return registry


def option_name(macro):
    if not macro.startswith("TC_"):
        raise ValueError(macro + " is not a TC_ macro")
    return "TINY_CRYPTO_" + macro[3:]


def features():
    """Map each feature macro to its registry entry, in registry order."""
    return {feature["macro"]: feature for feature in load()["features"]}


def is_switch(feature):
    """An AUTO/ON/OFF feature. A feature with values takes one of their names."""
    return "values" not in feature


def cmake_definition(macro, value):
    """Return the -D argument that selects a resolved macro value."""
    feature = features()[macro]
    if feature.get("value_set") == "byte_count":
        if not re.fullmatch(r"0|[1-9][0-9]*", value) or int(value) > 0xffffffff:
            raise ValueError(f"{macro} expects a decimal byte count")
        choice = value
    elif is_switch(feature):
        if value not in ("0", "1"):
            raise ValueError("%s must be 0 or 1, not %s" % (macro, value))
        choice = "ON" if value == "1" else "OFF"
    else:
        names = [entry["name"] for entry in feature["values"]
                 if entry.get("value") is not None and str(entry["value"]) == value]
        if names:
            choice = names[0]
        elif feature.get("combine"):
            mask = int(value)
            matched = 0
            components = []
            for entry in feature["values"]:
                flag = entry.get("value", 0)
                if entry["name"] not in ("none", "all-enabled") and flag and mask & flag == flag:
                    components.append(entry["name"])
                    matched |= flag
            if not components or matched != mask:
                raise ValueError("%s has no named flags for %s" % (macro, value))
            choice = "+".join(components)
        else:
            raise ValueError("%s has no named value %s" % (macro, value))
    return "-D%s=%s" % (option_name(macro), choice)
