#!/usr/bin/env python3
"""Function signatures of a C source, classified for CBMC triage harness generation.

    signatures.py <source.c> [clang args...]   (run from the target's source root)

Prints one line per function defined in the file: name, class, parameter types. Classes:
  scalars   every parameter is an integer, bool or enum (by value)
  bytes     scalars plus pointers to bytes (char, int8_t, uint8_t, const or not), each followed
            by an integer parameter taken as its length
  outs      bytes plus pointers to single integers (out parameters) and structs by value whose
            fields are all integers (such as a span)
  other     anything else (pointers to structs, structs by value, function pointers, ...)
"""
import json
import re
import subprocess
import sys

INT = re.compile(r"^(const )?(_Bool|bool|char|signed char|unsigned char|short|unsigned short|int|unsigned int|"
                 r"long|unsigned long|long long|unsigned long long|u?int(8|16|32|64)_t|size_t|ssize_t|uintptr_t|"
                 r"ptrdiff_t|enum \w+)$")
BYTEPTR = re.compile(r"^(const )?(char|signed char|unsigned char|u?int8_t) \*( ?const)?$")


INTPTR = re.compile(r"^(.*) \*$")


def classify(types, desugared, flat):
    kinds = []
    for t, d in zip(types, desugared):
        if INT.match(t) or INT.match(d):
            kinds.append("int")
        elif BYTEPTR.match(t) or BYTEPTR.match(d):
            kinds.append("bytes")
        elif t in flat or d in flat:
            kinds.append("out")
        elif INTPTR.match(t) and (INT.match(INTPTR.match(t).group(1)) or INT.match(INTPTR.match(d).group(1) if INTPTR.match(d) else "")):
            kinds.append("out")
        else:
            kinds.append("other")
    if "other" in kinds:
        return "other"
    for i, k in enumerate(kinds):
        if k == "bytes" and not (i + 1 < len(kinds) and kinds[i + 1] == "int"):
            return "other"
    if "out" in kinds:
        return "outs"
    return "bytes" if "bytes" in kinds else "scalars"


def main():
    src, args = sys.argv[1], sys.argv[2:]
    out = subprocess.run(["clang", "-fsyntax-only", "-Xclang", "-ast-dump=json", "-Xclang", "-ast-dump-filter=",
                          *args, src], capture_output=True, text=True, errors="replace")
    ast = json.loads(out.stdout)
    # Structs whose fields are all integers or such structs, by every name they go by.
    flat = set()
    records = {}
    for node in ast.get("inner", []):
        if node.get("kind") == "RecordDecl" and node.get("completeDefinition") and node.get("name"):
            records["struct " + node["name"]] = [f["type"].get("desugaredQualType", f["type"]["qualType"])
                                                 for f in node.get("inner", []) if f.get("kind") == "FieldDecl"]
    changed = True
    while changed:
        changed = False
        for name, fields in records.items():
            if name not in flat and fields and all(INT.match(f) or f in flat for f in fields):
                flat.add(name)
                changed = True
    for node in ast.get("inner", []):
        if node.get("kind") == "TypedefDecl":
            d = node["type"].get("desugaredQualType", node["type"]["qualType"])
            if d in flat:
                flat.add(node["name"])
    for node in ast.get("inner", []):
        if node.get("kind") != "FunctionDecl" or "inner" not in node:
            continue
        if not any(c.get("kind") == "CompoundStmt" for c in node["inner"]):
            continue
        loc = node.get("loc", {})
        if loc.get("includedFrom") or (loc.get("file") and not loc["file"].endswith(src.split("/")[-1])):
            continue
        params = [c for c in node["inner"] if c.get("kind") == "ParmVarDecl"]
        types = [p["type"]["qualType"] for p in params]
        desugared = [p["type"].get("desugaredQualType", p["type"]["qualType"]) for p in params]
        ret = node["type"]["qualType"].split("(")[0].strip()
        print(f"{node['name']}\t{classify(types, desugared, flat)}\t{ret}\t" + "; ".join(types))


if __name__ == "__main__":
    main()
