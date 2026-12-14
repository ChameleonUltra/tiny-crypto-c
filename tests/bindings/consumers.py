# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Find host calls and delegated operations independently of declarations."""
import ast
from collections import defaultdict
import re

from bindings.rust_adapters import source_tokens


def dotnet_calls(source):
    code = source_tokens(source)
    code = re.sub(r"\bpartial\s+\w+\s+TC_FFI_\w+\s*\(", "(", code)
    return set(re.findall(r"\b(TC_FFI_[a-z]\w*)\s*(?=[(,)])", code))


def rust_calls(source):
    code = re.sub(r"\bfn\s+TC_FFI_\w+\s*\(", "(", source_tokens(source))
    calls = set(re.findall(r"\b(TC_FFI_[a-z]\w*)\s*\(", code))
    delegates = set(re.findall(r",\s*ffi::(TC_FFI_[a-z]\w*)\s*(?=[,)])", code))
    return calls | (delegates - set(re.findall(r"\bstruct\s+(TC_FFI_\w+)", code)))


def selectors(module):
    """Index literal selectors passed to helpers or used in dispatch tables."""
    arguments = defaultdict(set)
    selected = set()
    methods = set()
    bound = {}
    for node in ast.walk(module):
        if isinstance(node, ast.Call):
            target = ast.unparse(node.func).split(".")[-1]
            methods.add(target)
            if target == "bind":
                continue
            for i, arg in enumerate(node.args):
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    arguments[target, i].add(arg.value)
                elif isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name):
                    if arg.value.id == "HkdfOperation":
                        arguments[target, i].add(arg.attr.lower())
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call = node.value
            if ast.unparse(call.func) == "bind" and isinstance(call.args[0], ast.Constant):
                bound[ast.unparse(node.targets[0]).split(".")[-1]] = call.args[0].value
    for fn in (item for item in ast.walk(module) if isinstance(item, ast.FunctionDef)):
        params = [arg.arg for arg in fn.args.args if arg.arg != "self"]
        for node in ast.walk(fn):
            if (isinstance(node, ast.Call) and ast.unparse(node.func) == "self._call" and
                    node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in params):
                arguments["_call", 0].update(arguments[fn.name, params.index(node.args[0].id)])
            if not isinstance(node, ast.Subscript) or not isinstance(node.value, ast.Attribute):
                continue
            if node.value.attr not in ("_ops", "_operations", "_transcript"):
                continue
            key = node.slice
            if isinstance(key, ast.Constant):
                selected.add(key.value)
            elif isinstance(key, ast.Name) and key.id in params:
                selected.update(arguments[fn.name, params.index(key.id)])
            elif isinstance(key, ast.JoinedStr):
                template = ast.unparse(key)[2:-1].replace("{operation.name.lower()}", "{operation}")
                for i, name in enumerate(params):
                    field = "{" + name + "}"
                    if field in template:
                        selected.update(template.replace(field, value) for value in arguments[fn.name, i])
    return arguments, selected, methods, bound


def session_names(module, protocol, used):
    """Resolve constructor aliases against the actual bind calls and table keys."""
    prefix = "osdp_sc_" if protocol == "osdp" else protocol + "_"
    aliases = {}
    for node in ast.walk(module):
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
                    continue
                if isinstance(value, ast.Call) and ast.unparse(value.func) == "bind":
                    aliases[key.value] = value.args[0].value
                if key.value.startswith("scp02_"):
                    aliases[key.value.removeprefix("scp02_")] = key.value
    if protocol == "osdp":
        aliases["session_clear"] = "osdp_sc_clear"
    return {aliases.get(operation, prefix + operation) for operation in used}


def python_calls(sources):
    modules = {name: ast.parse(source) for name, source in sources.items()}
    main = modules.get("tiny_crypto", ast.Module(body=[], type_ignores=[]))
    args, names, _, _ = selectors(main)
    common = modules.get("_tiny_crypto_session", ast.Module(body=[], type_ignores=[]))
    shared, _, methods, bound = selectors(common)
    names.update(bound[key] for key in bound.keys() & methods)
    dispatch = "_operations[operation]" in methods
    clears = any(ast.unparse(call) == "self._call(self._clear_operation)"
                 for call in ast.walk(common) if isinstance(call, ast.Call))
    if dispatch:
        names.update(args["_call", 0])
        selectors_used = {ast.unparse(call.args[0]) for call in ast.walk(main)
                          if isinstance(call, ast.Call) and call.args and ast.unparse(call.func) == "self._call"}
        clear_context = clears and any(isinstance(node, ast.JoinedStr) and "{self._prefix}_clear" in ast.unparse(node)
                                for node in ast.walk(main))
        for cls in (item for item in main.body if isinstance(item, ast.ClassDef)):
            for item in cls.body:
                if not isinstance(item, ast.Assign) or not isinstance(item.value, ast.Constant):
                    continue
                attrs = {target.id for target in item.targets if isinstance(target, ast.Name)}
                if "_clear_operation" in attrs and clears:
                    names.add(item.value.value)
                if "_prefix" in attrs:
                    if clear_context:
                        names.add(item.value.value + "_clear")
                    if any("{self._prefix}_update" in expr for expr in selectors_used):
                        names.add(item.value.value + "_update")
                if "_final_operation" in attrs and "self._final_operation" in selectors_used:
                    names.add(item.value.value)

    # Session constructors bind short local names to protocol-specific exports.
    for protocol in ("scp03", "scp11", "scp_tdea", "osdp"):
        module = modules.get("tiny_crypto_" + protocol)
        if not module:
            continue
        calls, used, local_methods, bindings = selectors(module)
        names.update(bindings[key] for key in bindings.keys() & (methods | local_methods))
        if dispatch:
            used.update(calls["_call", 0])
            if clears:
                used.add("session_clear")
                for cls in module.body:
                    if not isinstance(cls, ast.ClassDef) or not any(
                            ast.unparse(base) == "_NativeSession" for base in cls.bases):
                        continue
                    for item in cls.body:
                        if (isinstance(item, ast.Assign) and isinstance(item.value, ast.Constant)
                                and any(ast.unparse(t) == "_clear_operation" for t in item.targets)):
                            used.add(item.value.value)
            for helper in ("_fixed", "_proof", "_command", "_protect"):
                used.update(calls[helper, 0])
        if "_size" in methods and "_alignment" in methods:
            used.update(calls["pop", 0] & {"session_size", "session_alignment"})
        if protocol in calls["_messaging_operations", 1] and dispatch:
            used.update(shared["_command", 0], shared["_response", 0], shared["_call", 0])
        if protocol == "scp03" and dispatch:
            used.update(calls["Session", 1])
        names.update(session_names(module, protocol, used))
    return {"TC_FFI_" + n for n in names}


def host_calls(bindings):
    return {
        "Python": python_calls({path.stem: path.read_text() for path in (bindings / "python").glob("*.py")}),
        ".NET": dotnet_calls("\n".join(path.read_text() for path in (bindings / "dotnet").glob("*.cs"))),
        "Rust host": rust_calls("\n".join(path.read_text() for path in (bindings / "rust").glob("*.rs"))),
    }
