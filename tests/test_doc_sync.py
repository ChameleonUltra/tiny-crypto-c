# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check README.md, docs/*.md and the public headers against the source tree.

The checks catch documentation that names removed identifiers, links to
missing files or headings, calls functions with the wrong argument count,
initializes public structures with the wrong fields, or misstates the CMake
options. Public headers must open with a module block that links docs/api.md,
and no public function may take more than eight parameters.

TC_DOC_SYNC_CC and TC_DOC_SYNC_CXX name GCC-compatible compilers. When set,
every self-contained code block, one that includes a tiny_crypto header, is
compiled with -fsyntax-only and warnings as errors against the desktop profile.
"""
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import feature_registry  # noqa: E402
READMES = [ROOT / name for name in ("README.md", "bindings/rust/README.md",
                                    "bindings/dotnet/README.md", "docs/README-C.md")]
DOCUMENTS = sorted(set(READMES).union((ROOT / "docs").glob("*.md")))
# Documented identifiers must appear in one of these trees. tests and tools
# hold the environment variables and generators that docs/testing.md names.
DEFINITION_TREES = ("src", "ffi", "bindings", "examples", "cmake", "tests", "tools", "CMakeLists.txt")
IDENTIFIER = re.compile(r"\b(?:TC_|TINY_CRYPTO_|example_)\w+")
CODE_BLOCK = re.compile(r"```(?:c|cpp|c\+\+)\n(.*?)```", re.S)
STRUCT_INIT = re.compile(r"(?:const\s+)?(TC_\w+)\s+(\w+)(\[\w*\])?\s*=\s*\{")
LINK = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")
ANCHOR_LINK = re.compile(r"\]\(([^)#\s]*)#([^)\s]+)\)")
REPOSITORY_URL = "https://github.com/mistial-dev/tiny-crypto-c/"
HEADERS = sorted((ROOT / "src" / "tiny_crypto").glob("*.h")) + sorted(
    (ROOT / "src" / "tiny_crypto").glob("*.hpp"))
# Prose wraps at this column. Link targets do not count, since they cannot be
# wrapped. Tables, code blocks, badges and a line holding one code span are
# exempt.
MAX_PROSE_COLUMNS = 100
# Definitions for compiling code blocks: the desktop profile plus the options
# it leaves off.
SNIPPET_DEFINITIONS = ("-DTC_RESOURCE_PROFILE=3", "-DTC_DES_ENABLE_ISO9797=1")
# README.md cell text for an AUTO value that follows another feature.
FOLLOWED_LABELS = {"TC_ENABLE_SCP": "SCP",
                   **{f"TC_SCP_ENABLE_{protocol}": f"SCP{protocol}"
                      for protocol in ("01", "02", "03", "11")},
                   "TC_ENABLE_TRUST_ANCHOR_FORMAT": "format", "TC_ENABLE_EC": "EC",
                   "TC_ENABLE_EAC_CVC": "EAC CVC",
                   "TC_ENABLE_TWIC_OBJECT_CRYPTO": "crypto",
                   "TC_ENABLE_TWIC": "TWIC", "TC_ENABLE_PIV_CHUID": "CHUID",
                   "TC_ENABLE_PIV_OBJECTS": "objects", "TC_ENABLE_X509": "X.509",
                   "TC_ENABLE_X509_CERTIFICATE": "certificate",
                   "TC_ENABLE_X509_REVOCATION": "revocation", "TC_ENABLE_X509_OCSP": "OCSP",
                   "TC_ENABLE_CMS": "CMS", "TC_ENABLE_KEY_CHALLENGE": "challenge",
                   "TC_ENABLE_RSA": "RSA", "TC_ENABLE_APDU": "APDU", "TC_AES_ENABLE_DYNAMIC": "dynamic",
                   **{f"TC_{cipher}_ENABLE_{mode}": f"{cipher}-{mode}"
                      for cipher, modes in (("AES", ("ECB", "CBC")),
                                            ("DES", ("ECB", "CBC", "CFB1", "CFB8", "CFB64")))
                      for mode in modes},
                   "TC_ENABLE_CRC": "CRC", "TC_ENABLE_KMAC256": "KMAC256",
                   "TC_KMAC256_GENERATE": "KMAC256 generation",
                   "TC_ENABLE_KDF": "KBKDF", "TC_AES_ENABLE_CMAC": "AES-CMAC", "TC_DES_ENABLE_CMAC": "TDEA-CMAC",
                   "TC_DES_CMAC_KDF_PROVIDER": "TDEA-KBKDF",
                   "TC_DES_CMAC_DES_GENERATE": "DES generation",
                   "TC_DES_CMAC_TDEA2_GENERATE": "TDEA2 generation",
                   "TC_DES_CMAC_TDEA3_GENERATE": "TDEA3 generation",
                   **{f"TC_ENABLE_SHA{width}": f"SHA-{width}" for width in (1, 224, 256, 384, 512)},
                   "TC_ENABLE_MD5": "MD5",
                   **{f"TC_SHA{width}_PUBLIC": f"SHA-{width} public"
                      for width in (1, 224, 256, 384, 512)},
                   **{f"TC_HMAC_SHA{width}_GENERATE": f"HMAC-SHA-{width} generation"
                      for width in (1, 224, 256, 384, 512)}}
# Code blocks meet the library's own warning flags.
SNIPPET_WARNINGS = ("-Wall", "-Wextra", "-Wpedantic", "-Werror")


def strip_c_comments(text):
    """Remove comments and preprocessor lines from C source text."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))


def matching_brace(text, start):
    """Return the index just past the brace that closes the one before start."""
    depth = 1
    index = start
    while depth:
        depth += {"{": 1, "}": -1}.get(text[index], 0)
        index += 1
    return index


def top_level(text):
    """Return text with nested brace contents removed."""
    output = []
    depth = 0
    for character in text:
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
        elif depth == 0:
            output.append(character)
    return "".join(output)


def member_names(body):
    """Return the direct member names of a struct body, in order."""
    names = []
    for declaration in top_level(body).split(";"):
        function_pointer = re.search(r"\(\s*\*\s*(\w+)\s*\)", declaration)
        if function_pointer:
            names.append(function_pointer.group(1))
            continue
        declaration = re.sub(r"\[[^\]]*\]", "", declaration)
        for declarator in declaration.split(","):
            words = re.findall(r"\w+", declarator)
            if words:
                names.append(words[-1])
    return names


def public_structs():
    """Map each typedef struct name in the public headers to its members."""
    structs = {}
    for header in (ROOT / "src").rglob("*.h"):
        text = strip_c_comments(header.read_text())
        for match in re.finditer(r"typedef\s+struct\s*\w*\s*\{", text):
            end = matching_brace(text, match.end())
            name = re.match(r"\s*(\w+)\s*;", text[end:])
            if name:
                structs[name.group(1)] = member_names(text[match.end():end - 1])
    return structs


def initializer_items(body):
    """Split an initializer list at its top-level commas."""
    items = []
    depth = 0
    current = ""
    for character in strip_c_comments(body):
        if character in "{([":
            depth += 1
        elif character in "})]":
            depth -= 1
        if character == "," and depth == 0:
            items.append(current.strip())
            current = ""
        else:
            current += character
    items.append(current.strip())
    return [item for item in items if item]


def defined_identifiers():
    # Feature options are derived from their macros by the registry naming rule.
    names = {feature_registry.option_name(macro) for macro in feature_registry.features()}
    for tree in DEFINITION_TREES:
        path = ROOT / tree
        files = [path] if path.is_file() else [f for f in path.rglob("*") if f.is_file()]
        for source in files:
            # This checker's own text defines nothing.
            if source.resolve() == Path(__file__).resolve():
                continue
            try:
                names.update(IDENTIFIER.findall(source.read_text()))
            except (UnicodeDecodeError, OSError):
                pass
    return names


def slug(heading):
    """Return the GitHub anchor for a Markdown heading."""
    text = re.sub(r"[`*_]", "", heading.strip().lower())
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(document):
    """Return the heading anchors of a Markdown document."""
    names = set()
    in_code = False
    for line in document.read_text().split("\n"):
        if line.startswith("```"):
            in_code = not in_code
        elif not in_code and line.startswith("#"):
            names.add(slug(line.lstrip("#")))
    return names


def repository_path(document, target):
    """Resolve paths in the checkout, including absolute links in crate READMEs."""
    if target.rstrip("/") == REPOSITORY_URL.rstrip("/"):
        return ROOT / "README.md"
    for view in ("blob", "tree"):
        prefix = f"{REPOSITORY_URL}{view}/master/"
        if target.startswith(prefix):
            return ROOT / target.removeprefix(prefix)
    if re.match(r"[a-z]+:", target):
        return None
    return (document.parent / target).resolve() if target else document


def prose_lines(document):
    """Yield (line number, text) for lines outside code blocks and tables."""
    in_code = False
    for number, line in enumerate(document.read_text().split("\n"), 1):
        if line.startswith("```"):
            in_code = not in_code
            continue
        if not in_code and not line.startswith("|"):
            yield number, line


def split_arguments(text):
    """Split a call's argument text at its top-level commas."""
    arguments = []
    depth = 0
    current = ""
    for character in text:
        if character in "{([":
            depth += 1
        elif character in "})]":
            depth -= 1
        if character == "," and depth == 0:
            arguments.append(current.strip())
            current = ""
        else:
            current += character
    if current.strip():
        arguments.append(current.strip())
    return arguments


def closing_paren(text, start):
    """Return the index of the parenthesis closing the one before start."""
    depth = 1
    index = start
    while depth and index < len(text):
        depth += {"(": 1, ")": -1}.get(text[index], 0)
        index += 1
    return index - 1 if depth == 0 else None


def public_arities(macros=True):
    """Map each public function, and optionally each function-like macro, to
    its parameter counts."""
    arities = {}
    for header in HEADERS:
        raw = re.sub(r"/\*.*?\*/", " ", header.read_text(), flags=re.S)
        raw = re.sub(r"//[^\n]*", "", raw)
        for match in re.finditer(r"#define\s+(TC_\w+)\(([^)]*)\)", raw) if macros else ():
            count = len([p for p in match.group(2).split(",") if p.strip()])
            arities.setdefault(match.group(1), set()).add(count)
        code = strip_c_comments(raw)
        for match in re.finditer(r"[\w\*]\s+\**(TC_\w+)\s*\(", code):
            end = closing_paren(code, match.end())
            if end is None or not re.match(r"\s*[;{]", code[end + 1:]):
                continue
            parameters = split_arguments(code[match.end():end])
            count = 0 if parameters in ([], ["void"]) else len(parameters)
            arities.setdefault(match.group(1), set()).add(count)
    return arities


def cmake_sources():
    return (ROOT / "CMakeLists.txt").read_text() + "".join(
        path.read_text() for path in sorted((ROOT / "cmake").glob("*.cmake")))


def profile_options():
    """Map each AUTO/ON/OFF option to its (default, micro, mini, desktop) AUTO values.

    The registry names the options. config.h holds the profile values, or names
    the feature an option follows. configuration.md shows a followed feature by the
    label in FOLLOWED_LABELS."""
    config = feature_registry.config_text()
    values = {m.group(1): tuple("ON" if v == "1" else "OFF" for v in m.groups()[1:])
              for m in re.finditer(r"#define (TC_\w+) TC_PROFILE_VALUE\((\d+), (\d+), (\d+), (\d+)\)",
                                   config)}
    follows = dict(re.findall(r"^#define (TC_\w+) (TC_\w+)$", config, re.M))
    options = {}
    for macro, feature in feature_registry.features().items():
        if not feature_registry.is_switch(feature):
            continue
        if macro in values:
            options[feature_registry.option_name(macro)] = values[macro]
        else:
            parent = follows.get(macro)
            if parent not in FOLLOWED_LABELS:
                raise AssertionError(f"{macro} has no documented AUTO label for {parent}")
            options[feature_registry.option_name(macro)] = (FOLLOWED_LABELS[parent],) * 4
    return options


def value_options():
    """Map each value option to its (value names, default name)."""
    return {feature_registry.option_name(macro): ([v["name"] for v in feature["values"]],
                                                  feature["default"])
            for macro, feature in feature_registry.features().items()
            if not feature_registry.is_switch(feature)}


def configuration_option_rows():
    """Map each option in a docs/configuration.md table to its cells after the name."""
    rows = {}
    for line in (ROOT / "docs" / "configuration.md").read_text().split("\n"):
        match = re.match(r"\|\s*`(TINY_CRYPTO_\w+)`\s*\|(.*)\|\s*$", line)
        if match:
            rows[match.group(1)] = [cell.strip() for cell in match.group(2).split("|")]
    return rows


# Only the relevant migration guide can name each retired identifier.
RETIRED_IDENTIFIERS = {
    "migration-2.0.md": {"TC_PIV_CMS_BIOMETRIC_LEGACY", "TC_CHUID_PROFILE_LEGACY_KEY_MAP"},
}


class DocumentationTests(unittest.TestCase):
    def test_binding_links(self):
        guides = {"c": "docs/README-C.md", "rust": "bindings/rust/README.md",
                  "dotnet": "bindings/dotnet/README.md", "python": "docs/python.md"}
        brands = {"c": "Tiny-Crypto-C", "rust": "Tiny-Crypto-Rust",
                  "dotnet": "OpenPhysical.TinyCryptoNet", "python": "Tiny-Crypto-Python"}
        pages = [*guides.items(), ("python", "bindings/python/README.md"), ("", "README.md")]
        for language, path in pages:
            text = (ROOT / path).read_text()
            heading, = re.findall(r"^# (.+)$", text, re.M)
            self.assertTrue(heading.startswith(brands.get(language, "Tiny-Crypto")), path)
            if language == "python":
                self.assertEqual(heading, brands[language])
            if language:
                self.assertIn("https://tiny-crypto.mistial.dev/#choose-a-language", text, path)
            for other in guides.keys() - {language}:
                self.assertIn(f"[{brands[other]}](https://tiny-crypto.mistial.dev/{other}/)", text, path)

    def test_package_guides(self):
        sections = {"Features", "Supported Algorithms", "Quick Start", "API Reference", "License"}
        for document in READMES:
            with self.subTest(document=document):
                text = document.read_text()
                self.assertEqual(len(re.findall(r"^# .+", text, re.M)), 1)
                self.assertFalse(sections - set(re.findall(r"^## (.+)$", text, re.M)))
                quick_start = text.split("## Quick Start\n", 1)[1].split("\n## ", 1)[0]
                self.assertIn("```", quick_start)

    def test_named_identifiers_exist(self):
        defined = defined_identifiers()
        for document in DOCUMENTS:
            retired = RETIRED_IDENTIFIERS.get(document.name, set())
            for name in sorted(set(IDENTIFIER.findall(document.read_text())) - retired):
                # A trailing underscore names a family, such as TC_RSA_.
                if name.endswith("_"):
                    found = any(known.startswith(name) for known in defined)
                else:
                    found = name in defined
                self.assertTrue(found, document.name + " names missing " + name)

    def test_repository_links_resolve(self):
        for document in DOCUMENTS:
            text = document.read_text()
            for target in LINK.findall(text) + re.findall(r"^\[[^\]]+\]: (\S+)", text, re.M):
                target = target.split("#", 1)[0]
                path = repository_path(document, target)
                if path is not None:
                    self.assertTrue(path.exists(), document.name + " links missing " + target)

    def test_struct_initializers_match_headers(self):
        """Positional initializers set every member. Designated ones name real members."""
        structs = public_structs()
        for document in DOCUMENTS:
            text = document.read_text()
            for block in CODE_BLOCK.finditer(text):
                code = block.group(1)
                for match in STRUCT_INIT.finditer(code):
                    type_name, variable, array = match.groups()
                    fields = structs.get(type_name)
                    if array or fields is None:
                        continue
                    end = matching_brace(code, match.end())
                    items = initializer_items(code[match.end():end - 1])
                    line = text[:block.start()].count("\n") + code[:match.start()].count("\n") + 2
                    where = "%s:%d %s %s" % (document.name, line, type_name, variable)
                    if items == ["0"]:
                        continue
                    designated = [item for item in items if item.startswith(".")]
                    if designated:
                        self.assertEqual(len(designated), len(items), where + " mixes styles")
                        for item in designated:
                            field = re.match(r"\.(\w+)", item).group(1)
                            self.assertIn(field, fields, where + " has no member " + field)
                    else:
                        self.assertEqual(len(items), len(fields),
                                         where + " must initialize " + ", ".join(fields))

    def test_heading_anchors_resolve(self):
        for document in DOCUMENTS:
            text = document.read_text()
            references = re.findall(r"^\[[^\]]+\]: ([^#\s]+)#(\S+)", text, re.M)
            for target, anchor in ANCHOR_LINK.findall(text) + references:
                path = repository_path(document, target)
                if path is None or path.suffix != ".md":
                    continue
                self.assertIn(anchor, anchors(path),
                              "%s links missing heading %s#%s" % (document.name, target, anchor))

    def test_documents_carry_spdx_headers(self):
        for document in DOCUMENTS:
            head = document.read_text().split("\n")[:5]
            self.assertTrue(head[0].startswith("<!-- SPDX-FileCopyrightText:"),
                            document.name + " lacks an SPDX copyright line")
            self.assertTrue(any("SPDX-License-Identifier:" in line for line in head),
                            document.name + " lacks an SPDX license line")

    def test_prose_is_wrapped(self):
        for document in DOCUMENTS:
            for number, line in prose_lines(document):
                single_span = line.startswith("`") and line.endswith("`") and line.count("`") == 2
                badge = line.startswith("[![")
                visible = re.sub(r"\]\([^)\s]*\)", "]()", line)
                self.assertFalse(len(visible) > MAX_PROSE_COLUMNS and not (single_span or badge),
                                 "%s:%d exceeds %d columns" % (document.relative_to(ROOT), number,
                                                               MAX_PROSE_COLUMNS))

    def test_calls_match_header_arity(self):
        arities = public_arities()
        for document in DOCUMENTS:
            text = document.read_text()
            for block in CODE_BLOCK.finditer(text):
                code = strip_c_comments(block.group(1))
                for match in re.finditer(r"\b(TC_\w+)\s*\(", code):
                    if match.group(1) not in arities:
                        continue
                    end = closing_paren(code, match.end())
                    self.assertIsNotNone(end, document.name + " has an unclosed call")
                    count = len(split_arguments(code[match.end():end]))
                    line = text[:block.start()].count("\n") + code[:match.start()].count("\n") + 2
                    self.assertIn(count, arities[match.group(1)],
                                  "%s:%d calls %s with %d arguments" % (document.name, line,
                                                                        match.group(1), count))

    def test_public_functions_take_at_most_eight_parameters(self):
        """docs/api.md: calls with more inputs take a request structure."""
        for name, counts in sorted(public_arities(macros=False).items()):
            self.assertLessEqual(max(counts), 8, name + " takes more than eight parameters")

    def test_headers_open_with_module_block(self):
        """Each public header opens with a block that links the API contracts."""
        for header in HEADERS:
            text = header.read_text()
            first_declaration = re.search(
                r"^(typedef|struct|enum|namespace|class|extern|TC_\w+ |void |size_t |uint)", text,
                re.M)
            comments = re.findall(r"/\*.*?\*/", text[:first_declaration.start()] if
                                  first_declaration else text, re.S)
            blocks = [c for c in comments if "SPDX-License-Identifier" not in c or "docs/" in c]
            self.assertTrue(blocks and "docs/api.md" in blocks[0],
                            header.name + " lacks a module block linking docs/api.md")
            for guide in re.findall(r"docs/[\w.-]+\.md", text):
                self.assertTrue((ROOT / guide).exists(), header.name + " names missing " + guide)

    def test_configuration_lists_every_option(self):
        rows = configuration_option_rows()
        for name, values in sorted(profile_options().items()):
            self.assertIn(name, rows, "docs/configuration.md lacks option " + name)
            self.assertEqual(tuple(rows[name][:4]), values,
                             "docs/configuration.md %s defaults must be default, micro, mini, desktop %s"
                             % (name, "/".join(values)))
        for name, (names, default) in sorted(value_options().items()):
            self.assertIn(name, rows, "docs/configuration.md lacks option " + name)
            documented = re.findall(r"`([^`]+)`", rows[name][0])
            self.assertEqual(documented, names, "docs/configuration.md %s values must be %s"
                             % (name, ", ".join(names)))
            self.assertEqual(rows[name][1], "`" + default + "`",
                             "docs/configuration.md %s default must be %s" % (name, default))
        documented = (ROOT / "docs" / "configuration.md").read_text() + (ROOT / "docs" / "testing.md").read_text()
        sources = cmake_sources()
        declared = re.findall(r"option\((TINY_CRYPTO_\w+)", sources)
        declared += re.findall(r"set\((TINY_CRYPTO_\w+)\s[^)]*?\bCACHE\b", sources)
        for name in sorted(set(declared)):
            self.assertTrue("`" + name in documented,
                            "docs/configuration.md and docs/testing.md lack " + name)
        for name in sorted(rows):
            self.assertTrue(name in profile_options() or name in value_options() or
                            name in declared, "docs/configuration.md documents unknown option " + name)

    def test_code_blocks_compile(self):
        compilers = {"c": os.environ.get("TC_DOC_SYNC_CC"), "cpp": os.environ.get("TC_DOC_SYNC_CXX")}
        if not any(compilers.values()):
            self.skipTest("TC_DOC_SYNC_CC and TC_DOC_SYNC_CXX are unset")
        pattern = re.compile(r"```(c|cpp)\n(.*?)```", re.S)
        with tempfile.TemporaryDirectory() as directory:
            for document in DOCUMENTS:
                text = document.read_text()
                for index, block in enumerate(pattern.finditer(text)):
                    language, code = block.groups()
                    compiler = compilers[language]
                    if not compiler or "#include <tiny_crypto/" not in code:
                        continue
                    source = Path(directory) / ("%s_%d.%s" % (document.stem, index, language))
                    source.write_text(code)
                    standard = "-std=c99" if language == "c" else "-std=c++11"
                    result = subprocess.run(
                        [compiler, "-fsyntax-only", standard, *SNIPPET_WARNINGS, *SNIPPET_DEFINITIONS,
                         "-I" + str(ROOT / "src"), "-I" + str(ROOT / "examples"), str(source)],
                        capture_output=True, text=True)
                    line = text[:block.start()].count("\n") + 1
                    self.assertEqual(result.returncode, 0, "%s:%d does not compile:\n%s"
                                     % (document.name, line, result.stderr))


if __name__ == "__main__":
    unittest.main()
