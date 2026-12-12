#!/usr/bin/env python3
"""Writes THIRD-PARTY-NOTICES.txt: the third-party code in TunnelDeck's
builds and the license texts that come with it (LICENSE, section 9).

    packaging/notices/generate.py            write the file
    packaging/notices/generate.py --check    fail if it is out of date
    packaging/notices/generate.py --qt QT_PREFIX QTBASE_SRC QTSVG_SRC
                                             write qt.txt from Qt's sources

The Rust part comes from `cargo metadata` and the license files of each
crate (so the crates must have been fetched: `cargo fetch`). The Qt part,
for the Qt the macOS package carries, is written once per Qt version from
the qt_attribution.json files of its sources and kept in qt.txt.
"""

import json
import os
import re
import subprocess
import sys
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(ROOT, "THIRD-PARTY-NOTICES.txt")
QT_TXT = os.path.join(HERE, "qt.txt")

# what ships: the programs and the library the app links
ROOTS = {"tunneldeck-client", "tunneldeckctl", "tunneldeckd"}
TARGETS = ["aarch64-apple-darwin", "x86_64-apple-darwin", "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]

LICENSE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|COPYRIGHT|UNLICENSE|NOTICE)", re.I)
# files that always go along: extra notices, not a choice between licenses
ALWAYS = re.compile(r"^(COPYRIGHT|NOTICE|LICENSE-THIRD-PARTY)", re.I)
# of the licenses a crate offers, the one whose text goes in, first match wins
PREFERRED = ["MIT", "ISC", "BSD-3-Clause", "Unlicense", "Apache-2.0"]
# how a license's own file is named, or what its text says
FILE_OF = {
    "MIT": (r"^LICEN[CS]E[-_.]?MIT", r"Permission is hereby granted, free of charge"),
    "ISC": (r"^LICEN[CS]E[-_.]?ISC", r"Permission to use, copy, modify, and(/or)? distribute"),
    "BSD-3-Clause": (r"^LICEN[CS]E[-_.]?BSD", r"Redistribution and use in source and binary forms"),
    "Unlicense": (r"^UNLICENSE", r"This is free and unencumbered software"),
    "Apache-2.0": (r"^LICEN[CS]E[-_.]?APACHE", r"Apache License"),
}
# Qt components that the macOS package does not carry: other platforms, build
# scripts, tests, and what the official binaries take from the system (zlib)
# or leave out (Vulkan, the JPEG plugin)
QT_LEFT_OUT = {
    "extra-cmake-modules", "KWin", "Native Style for Android", "D3D12 Memory Allocator", "Gradle wrapper",
    "DejaVu Fonts", "Wintab API", "XCB-XInput", "Mipmap generator for D3D12", "Vulkan Memory Allocator",
    "Vulkan API Registry", "LibJPEG-turbo", "Data Compression Library (zlib)", "Sbom Test Parent", "Sbom Test Child",
}
QT_MODULES = {"qtcore", "qtgui", "qtwidgets", "qtsvg", "qtdbus"}
RULE = "=" * 79
LINE = "-" * 79


def heading(owners):
    return textwrap.wrap("For " + ", ".join(owners) + ":", 79, break_on_hyphens=False)


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read().replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")


def shipped_crates():
    crates = {}
    for target in TARGETS:
        meta = json.loads(subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
            cwd=ROOT, check=True, capture_output=True, text=True).stdout)
        packages = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        todo = [i for i, p in packages.items() if p["name"] in ROOTS]
        seen = set()
        while todo:
            i = todo.pop()
            if i in seen:
                continue
            seen.add(i)
            # normal dependencies only: build scripts and tests do not ship
            todo += [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
        for i in seen:
            p = packages[i]
            if p["source"] is not None:
                crates[(p["name"], p["version"])] = p
    return [crates[k] for k in sorted(crates)]


def split_top(expr, word):
    """Splits a license expression at `word` (AND, OR) outside parentheses."""
    out, buf, depth = [], [], 0
    for t in re.split(r"(\(|\)|\s+)", expr):
        if t == "(":
            depth += 1
        elif t == ")":
            depth -= 1
        if depth == 0 and t.strip() == word:
            out.append("".join(buf).strip())
            buf = []
        else:
            buf.append(t)
    out.append("".join(buf).strip())
    return [o[1:-1].strip() if o.startswith("(") and o.endswith(")") else o for o in out if o]


def license_files(crate):
    root = os.path.dirname(crate["manifest_path"])
    files = sorted(f for f in os.listdir(root) if LICENSE_FILE.match(f) and os.path.isfile(os.path.join(root, f)))
    expr = crate.get("license") or ""
    # a choice only for "A OR B": with AND (or no expression) every license file goes in
    if not expr or len(split_top(expr, "AND")) > 1:
        return root, files
    offered = [x.split(" WITH ")[0].strip() for x in split_top(expr, "OR")]
    for lic in [x for x in PREFERRED if x in offered]:
        name_re, text_re = FILE_OF[lic]
        named = [f for f in files if re.match(name_re, f, re.I)]
        if not named:
            named = [f for f in files if not ALWAYS.match(f) and re.search(text_re, read(os.path.join(root, f)))]
        if named:
            return root, named[:1] + [f for f in files if ALWAYS.match(f)]
    return root, files


def rust_part():
    crates = shipped_crates()
    lines = [RULE, "Rust crates", RULE, "",
             "TunnelDeck's programs (the app, tunneldeckctl and tunneldeckd) are built with these Rust crates,",
             "linked into them. Where a crate offers a choice of licenses, the one whose text follows is used.", ""]
    texts = {}
    for c in crates:
        lines.append(f"{c['name']} {c['version']}: {c.get('license') or 'see its license file'}")
        root, files = license_files(c)
        for f in files:
            texts.setdefault(read(os.path.join(root, f)), []).append(f"{c['name']} {c['version']} ({f})")
    lines.append("")
    for text, owners in texts.items():
        lines += [LINE, *heading(owners), "", text, ""]
    return lines


def qt_part(prefix, sources):
    scanner = os.path.join(prefix, "libexec", "qtattributionsscanner")
    raw = subprocess.run([scanner, "--output-format", "json", "-s", *sources],
                         check=True, capture_output=True, text=True).stdout
    entries = [e for e in json.loads(raw) if e.get("QDocModule") in QT_MODULES and e["Name"] not in QT_LEFT_OUT]
    version = re.search(r"-src-([0-9.]+)", sources[0]).group(1)
    licenses = os.path.join(sources[0], "LICENSES")
    lines = [RULE, f"Qt {version} (in the macOS package only)", RULE, "",
             "TunnelDeck.app carries these parts of Qt, as The Qt Company builds them: the QtCore, QtGui,",
             "QtWidgets, QtSvg and QtDBus frameworks (Contents/Frameworks) and the cocoa, macstyle, svg and",
             "svgicon plugins (Contents/PlugIns). Qt is Copyright (C) The Qt Company Ltd. and other",
             "contributors, and these parts are used under the GNU Lesser General Public License version 3,",
             "whose text follows together with the GNU General Public License version 3 it adds to.",
             "",
             "The source code of this version of Qt is at",
             f"https://download.qt.io/official_releases/qt/{version.rsplit('.', 1)[0]}/{version}/submodules/",
             f"(qtbase-everywhere-src-{version} and qtsvg-everywhere-src-{version}). The app loads these",
             "libraries at run time, so a compatible build of them can take their place; sign the app again",
             "afterwards (for example: codesign --force --deep --sign - TunnelDeck.app).",
             "",
             "Qt includes the third-party code below, under the licenses given.", ""]
    texts = {}
    for e in sorted(entries, key=lambda e: e["Name"].lower()):
        version_note = f" {e['Version']}" if e.get("Version") else ""
        lines += [f"{e['Name']}{version_note}: {e.get('License') or e.get('LicenseId')}"]
        copyright = e.get("Copyright") or ""
        lines += ["  " + c for c in copyright.split("\n") if c.strip()]
        for path in [p.strip() for p in (e.get("LicenseFile") or "").split(",") if p.strip()]:
            texts.setdefault(read(path), []).append(e["Name"])
    lines.append("")
    for name in ("LGPL-3.0-only.txt", "GPL-3.0-only.txt"):
        texts.setdefault(read(os.path.join(licenses, name)), []).insert(0, "Qt (" + name[:-4] + ")")
    for text, owners in texts.items():
        lines += [LINE, *heading(dict.fromkeys(owners)), "", text, ""]
    return lines


def notices():
    head = ["Third-party notices for TunnelDeck", "",
            "TunnelDeck itself is under the TunnelDeck License (LICENSE). Its builds include the third-party",
            "code below, under its own licenses; nothing in the TunnelDeck License limits the rights these",
            "licenses give. The VPN programs TunnelDeck runs (OpenVPN, openfortivpn, strongSwan and",
            "openconnect) are separate programs, installed on their own, and are not part of these builds.",
            "", "This file is written by packaging/notices/generate.py.", ""]
    with open(QT_TXT, encoding="utf-8") as f:
        qt = f.read().rstrip("\n").split("\n")
    return "\n".join(head + rust_part() + qt) + "\n"


def main(args):
    if args[:1] == ["--qt"] and len(args) == 4:
        with open(QT_TXT, "w", encoding="utf-8") as f:
            f.write("\n".join(qt_part(args[1], args[2:])).rstrip("\n") + "\n")
        return 0
    text = notices()
    if args == ["--check"]:
        with open(OUT, encoding="utf-8") as f:
            if f.read() != text:
                print("THIRD-PARTY-NOTICES.txt is out of date: run packaging/notices/generate.py", file=sys.stderr)
                return 1
        return 0
    if args:
        print(__doc__, file=sys.stderr)
        return 2
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
