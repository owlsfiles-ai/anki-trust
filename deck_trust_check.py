#!/usr/bin/env python3
"""Pre-import trust checker for Anki deck packages (.apkg) — local tool.

Reads the package as a zip WITHOUT extracting to disk or executing
anything, and reports indicators that a deck carries active content
(scripts, iframes, dangerous URL schemes, network calls, crafted media
filenames, zip anomalies). It is a tripwire, not a guarantee: obfuscated
or novel payloads can pass, and a clean report does not make a deck safe.
Always import with an up-to-date Anki and only from sources you trust.

Format coverage (the point of v2):
- Legacy packages: collection.anki2 / collection.anki21 (plain SQLite),
  `media` as a JSON map, numbered media blobs stored plain.
- Modern packages (Anki >= 2.1.50 default export): collection.anki21b,
  the `media` index and each media blob are zstd-framed, and the media
  index is protobuf. v1 byte-scanned the *compressed* bytes and could
  report "no indicators" for a deck it had not actually read. v2
  decompresses when a decoder is available (Python 3.14+ stdlib
  `compression.zstd`, else a `zstd` CLI on PATH) and, when none is,
  reports the content as NOT SCANNED instead of clean.

Context matters for false positives: JavaScript in a card *template* is
common in legitimate decks, so template script alone is "review", while
the same markup inside a *note field*, or anything reaching localhost /
private networks / Anki's JS bridge, stays high severity.

Independent implementation using only the Python standard library (plus
the optional system zstd decoder); no Anki code is used. "Anki" is a
trademark of Ankitects Pty Ltd; this tool is not affiliated with or
endorsed by them.
"""
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import zipfile

MAX_ENTRIES = 20000
MAX_ENTRY_BYTES = 64 * 1024 * 1024       # per-entry cap for scanning
MAX_TOTAL_BYTES = 256 * 1024 * 1024      # total uncompressed cap
MAX_RATIO = 100                          # zip-bomb heuristic
MAX_NOTES_SCANNED = 200000               # structured-scan row caps; rows
MAX_TABLE_ROWS_SCANNED = 10000           # past a cap are disclosed as NOT
MAX_COL_ROWS_SCANNED = 1                 # scanned, never silently skipped
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

# (severity, label, regex, plain-language guidance)
PATTERNS = [
    ("high", "iframe tag", re.compile(rb"<\s*iframe\b", re.I),
     "Embedded frame; a known way to smuggle active pages into a card."),
    ("high", "object/embed tag", re.compile(rb"<\s*(object|embed)\b", re.I),
     "Embedded plugin/object content."),
    ("high", "javascript: URL (incl. entity/whitespace-obfuscated)",
     re.compile(rb"j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*(?::|&colon;)", re.I),
     "Link that runs code when clicked."),
    ("high", "vbscript: URL", re.compile(rb"vbscript\s*:", re.I),
     "Link that runs code when clicked."),
    ("high", "inline event handler (quoted or unquoted)",
     re.compile(rb"\bon\w+\s*=\s*(?:[\"']|[^\s>])", re.I),
     "HTML attribute that runs code on click/hover/load."),
    ("high", "srcdoc attribute", re.compile(rb"\bsrcdoc\s*=", re.I),
     "Inline embedded HTML document inside the card."),
    ("high", "form/formaction", re.compile(rb"<\s*form\b|\bformaction\s*=", re.I),
     "Form that can submit data to an external address."),
    ("high", "meta refresh redirect",
     re.compile(rb"<\s*meta[^>]+http-equiv\s*=\s*[\"']?\s*refresh", re.I),
     "Automatic redirect away from the card."),
    ("high", "base href hijack", re.compile(rb"<\s*base\s+[^>]*href\s*=", re.I),
     "Rewrites where every relative link in the card points."),
    ("high", "localhost/internal API reference",
     re.compile(rb"127\.0\.0\.1|localhost|\[::1\]|0\.0\.0\.0", re.I),
     "Card code reaching services on your own computer (e.g. AnkiConnect)."),
    ("high", "private-network address",
     re.compile(rb"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"
                rb"|\b[\w-]+\.local\b", re.I),
     "Card code reaching devices on your home/school network."),
    ("high", "Anki JS bridge call (pycmd/bridgeCommand)",
     re.compile(rb"\bpycmd\s*\(|\bbridgeCommand\s*\(", re.I),
     "Card code talking to Anki itself; legitimate only in decks you trust fully."),
    ("high", "file: URL", re.compile(rb"\bfile\s*://", re.I),
     "Link to files on your own computer."),
    ("medium", "script tag", re.compile(rb"<\s*script\b", re.I),
     "Code inside the deck. Common in legitimate card templates; "
     "suspicious inside note fields or media."),
    ("medium", "eval/Function constructor",
     re.compile(rb"\beval\s*\(|new\s+Function\s*\(", re.I),
     "Code that builds and runs more code at runtime (hides intent)."),
    ("medium", "network call from card (fetch/XHR/WebSocket)",
     re.compile(rb"\bfetch\s*\(|XMLHttpRequest|new\s+WebSocket|wss?://", re.I),
     "Card contacting the internet when shown (tracking or payload fetch)."),
    ("medium", "svg with script/onload",
     re.compile(rb"<\s*svg[^>]*\bon\w+\s*=|<\s*svg[\s\S]{0,2000}?<\s*script\b", re.I),
     "Image file that carries code."),
    ("medium", "data:text/html or data:image/svg+xml URI",
     re.compile(rb"data\s*:\s*(?:text/html|image/svg\+xml)", re.I),
     "Whole HTML/SVG document embedded in a link or image source."),
    ("medium", "CSS @import / external url()",
     re.compile(rb"@import\b|url\(\s*[\"']?https?://", re.I),
     "Styling loaded from the internet when the card is shown."),
    ("low", "external http(s) link",
     re.compile(rb"https?://[^\s\"'<>\\)]+", re.I),
     "Ordinary web link. Normal in many decks; check where it points."),
    ("low", "external image (possible tracking pixel)",
     re.compile(rb"<\s*img[^>]+src\s*=\s*[\"']https?://", re.I),
     "Image loaded from the internet; can reveal when/where you study."),
]

DANGEROUS_EXT = {".html", ".htm", ".js", ".mjs", ".exe", ".dll", ".bat", ".cmd",
                 ".sh", ".ps1", ".scr", ".jar", ".com", ".msi", ".app", ".command",
                 ".vbs", ".wsf", ".hta", ".lnk", ".reg"}
BIDI_CONTROLS = "‪‫‬‭‮⁦⁧⁨⁩"


def _zstd_decompress(data, cap=MAX_ENTRY_BYTES):
    """Return decompressed bytes, or None if no decoder / failure / over cap."""
    try:
        from compression import zstd as _z  # Python 3.14+
        out = _z.decompress(data, max_length=cap+1) if hasattr(_z, "decompress") else _z.decompress(data)
        return out if len(out) <= cap else None
    except Exception:
        pass
    exe = shutil.which("zstd")
    if not exe:
        return None
    try:
        proc = subprocess.Popen([exe, "-dcq"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        out, _ = proc.communicate(data, timeout=20)
        if proc.returncode != 0 or len(out) > cap:
            return None
        return out
    except Exception:
        return None


def maybe_decompress(name, data, findings, unscanned):
    """If zstd-framed, decompress; if impossible, record NOT SCANNED."""
    if not data.startswith(ZSTD_MAGIC):
        return data
    out = _zstd_decompress(data)
    if out is None:
        unscanned.append(name)
        findings.append({
            "severity": "medium", "where": name,
            "indicator": "content NOT scanned (zstd-compressed, no decoder available)",
            "count": 1, "sample": "",
            "guidance": "Install zstd (or use Python 3.14+) and re-check; "
                        "until then this part of the deck was not read at all."})
        return None
    return out


def _entity_decoded(data):
    """Decode numeric HTML entities so java&#x73;cript: reads as javascript:.
    Only used as an extra scan surface; counts take the max, never double."""
    def repl(m):
        try:
            raw = m.group(1)
            n = int(raw[1:], 16) if raw[:1] in (b"x", b"X") else int(raw)
            return bytes([n]) if 32 <= n < 127 else b" "
        except Exception:
            return b" "
    return re.sub(rb"&#([xX]?[0-9a-fA-F]+);?", repl, data)


def scan_bytes(where, data, findings, context="content"):
    decoded = _entity_decoded(data) if b"&#" in data else None
    if b"&" in data:
        named = re.sub(rb"&(colon|NewLine|Tab);", lambda m: {b"colon": b":", b"NewLine": b"\n", b"Tab": b"\t"}[m.group(1)], data, flags=re.I)
        decoded = named if decoded is None else decoded + b"\n" + named
    for severity, label, rx, guidance in PATTERNS:
        hits = rx.findall(data)
        if decoded is not None and (label.startswith("javascript:") or "event handler" in label):
            alt = rx.findall(decoded)
            if len(alt) > len(hits):
                hits = alt
        if not hits:
            continue
        sev = severity
        # Calibration: script in a card template is routine in legit decks.
        if label == "script tag" and context == "template":
            sev = "medium"
        elif label == "script tag" and context in ("note-field", "media"):
            sev = "high"
        sample = hits[0]
        if isinstance(sample, tuple):
            sample = sample[0]
        findings.append({
            "severity": sev, "where": where, "indicator": label,
            "count": len(hits),
            "sample": sample[:80].decode("utf-8", "replace"),
            "guidance": guidance})


def check_filename(name, findings, where=None):
    where = where or name
    norm = name.replace("\\", "/")
    if name.startswith(("/", "\\")) or ".." in norm.split("/") \
            or re.match(r"^[a-zA-Z]:", name):
        findings.append({"severity": "high", "where": where,
                         "indicator": "path traversal / absolute path in entry name",
                         "count": 1, "sample": name,
                         "guidance": "Filename tries to write outside the media folder."})
    if ":" in norm.split("/")[-1]:
        findings.append({"severity": "medium", "where": where,
                         "indicator": "colon in filename (NTFS alternate data stream)",
                         "count": 1, "sample": name, "guidance": "Hidden-stream trick on Windows."})
    if any(c in name for c in BIDI_CONTROLS):
        findings.append({"severity": "medium", "where": where,
                         "indicator": "unicode bidi control in filename (spoofing)",
                         "count": 1, "sample": name,
                         "guidance": "Filename visually disguises its real extension."})
    if re.search(r"[\"`$;&|<>]", name):
        findings.append({"severity": "medium", "where": where,
                         "indicator": "shell metacharacters in filename", "count": 1,
                         "sample": name, "guidance": "Filename crafted for command execution."})
    stripped = norm.rstrip(" .")
    ext = "." + stripped.rsplit(".",1)[-1].lower() if "." in stripped.rsplit("/",1)[-1] else ""
    if ext in DANGEROUS_EXT and stripped != norm:
        findings.append({"severity":"high","where":where,"indicator":"dangerous extension hidden by trailing space/dot","count":1,"sample":name,"guidance":"Windows strips trailing spaces/dots, reviving the executable type."})
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        findings.append({"severity":"medium","where":where,"indicator":"control/ANSI character in filename","count":1,"sample":repr(name),"guidance":"Terminal escape in a name can spoof audit output."})
    parts = norm.rsplit(".", 2)
    if len(parts) == 3 and ("." + parts[1].lower()) in DANGEROUS_EXT:
        findings.append({"severity": "medium", "where": where,
                         "indicator": "double extension hiding executable type",
                         "count": 1, "sample": name,
                         "guidance": "e.g. photo.exe.png style disguise."})


def _read_varint(buf, pos):
    result = shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            break
    return None, pos


def protobuf_media_names(data):
    """Best-effort parse of MediaEntries protobuf: field 1 = repeated entry,
    entry field 1 = filename. Falls back to printable-string extraction."""
    names = []
    pos = 0
    try:
        while pos < len(data):
            tag, pos = _read_varint(data, pos)
            if tag is None:
                break
            field, wire = tag >> 3, tag & 7
            if wire == 2:
                length, pos = _read_varint(data, pos)
                if length is None or pos + length > len(data):
                    break
                chunk = data[pos:pos + length]
                pos += length
                if field == 1:  # one media entry; scan its subfields
                    sub = 0
                    while sub < len(chunk):
                        stag, sub = _read_varint(chunk, sub)
                        if stag is None:
                            break
                        sfield, swire = stag >> 3, stag & 7
                        if swire == 2:
                            slen, sub = _read_varint(chunk, sub)
                            if slen is None or sub + slen > len(chunk):
                                break
                            if sfield == 1:
                                names.append(chunk[sub:sub + slen].decode("utf-8", "replace"))
                            sub += slen
                        elif swire == 0:
                            _, sub = _read_varint(chunk, sub)
                        else:
                            break
            elif wire == 0:
                _, pos = _read_varint(data, pos)
            else:
                break
    except Exception:
        pass
    if names:
        return names
    return [s.decode("utf-8", "replace")
            for s in re.findall(rb"[\x20-\x7e]{4,120}", data)
            if b"." in s]


def _record_truncation(pending, where, table, total, cap):
    """Queue a medium NOT-scanned finding if a row cap truncated a table.

    Medium, like oversized/zstd/unreadable unscanned content: a silent cap
    let a payload past the limit yield "no-indicators-found" and CLI
    exit 0 for rows never read. Queued, not appended, so the caller can
    drop it when the raw-byte fallback ends up scanning everything."""
    if total > cap:
        pending.append({
            "severity": "medium", "where": f"{where}:{table}",
            "indicator": f"content NOT scanned ({table} truncated at "
                         f"{cap} of {total} rows)",
            "count": total - cap, "sample": "",
            "guidance": "Rows past the scan cap were not read at all; "
                        "inspect the deck separately or split it and "
                        "re-check before importing."})


def scan_collection_sqlite(where, data, findings):
    """Attribute findings to note fields vs templates when the DB parses.
    Returns True if structured scan happened (caller skips raw byte scan)."""
    try:
        con = sqlite3.connect(":memory:")
        con.deserialize(data)
        tables = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    except Exception:
        return False
    scanned = False
    incomplete = False
    truncated = []
    try:
        if "notes" in tables:
            rows = con.execute("SELECT flds FROM notes LIMIT ?",
                               (MAX_NOTES_SCANNED,)).fetchall()
            _record_truncation(
                truncated, where, "notes",
                con.execute("SELECT COUNT(*) FROM notes").fetchone()[0],
                MAX_NOTES_SCANNED)
            blob = "\x1f".join(r[0] or "" for r in rows).encode("utf-8", "replace")
            scan_bytes(f"{where}:note-fields({len(rows)} notes)", blob, findings,
                       context="note-field")
            scanned = True
        if "col" in tables:
            try:
                cur = con.execute("SELECT * FROM col LIMIT ?",
                                  (MAX_COL_ROWS_SCANNED,))
                row = cur.fetchone()
                if row:
                    for col_name, value in zip(
                            (d[0] for d in cur.description), row):
                        if not isinstance(value, str) or not value:
                            continue
                        if col_name != "models":
                            # decks/dconf/conf/... can carry HTML (e.g. a
                            # deck description); scan them too, or a payload
                            # there reads as "no indicators" unread.
                            scan_bytes(f"{where}:col.{col_name}",
                                       value.encode("utf-8", "replace"),
                                       findings, context="content")
                            scanned = True
                            continue
                        models = json.loads(value)
                        tmpl, css = [], []
                        for m in models.values():
                            css.append(m.get("css", ""))
                            for t in m.get("tmpls", []):
                                tmpl += [t.get("qfmt", ""), t.get("afmt", "")]
                        scan_bytes(f"{where}:card-templates",
                                   "\n".join(tmpl).encode("utf-8", "replace"),
                                   findings, context="template")
                        scan_bytes(f"{where}:card-css",
                                   "\n".join(css).encode("utf-8", "replace"),
                                   findings, context="template")
                        scanned = True
                # After the parse above, so a failure that forces the
                # raw-byte fallback does not also claim truncation.
                _record_truncation(
                    truncated, where, "col",
                    con.execute("SELECT COUNT(*) FROM col").fetchone()[0],
                    MAX_COL_ROWS_SCANNED)
            except Exception:
                # Unparseable models etc.: structured scan is partial, so
                # the caller must raw-scan the DB instead of trusting it.
                incomplete = True
        # Schema-18: templates/notetypes carry protobuf config blobs.
        for table in ("templates", "notetypes"):
            if table in tables:
                _record_truncation(
                    truncated, where, table,
                    con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0],
                    MAX_TABLE_ROWS_SCANNED)
                cols = [r[1] for r in con.execute(f"PRAGMA table_info({table})")]
                for col in cols:
                    try:
                        vals = con.execute(
                            f"SELECT {col} FROM {table} LIMIT ?",
                            (MAX_TABLE_ROWS_SCANNED,)).fetchall()
                    except Exception:
                        continue
                    blob = b"\n".join(v[0] for v in vals if isinstance(v[0], bytes))
                    if blob:
                        scan_bytes(f"{where}:{table}.{col}", blob, findings,
                                   context="template")
                        scanned = True
        for table in sorted(tables - {"notes", "col", "templates", "notetypes"}):
            _record_truncation(truncated, where, table, con.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0], MAX_TABLE_ROWS_SCANNED)
            for col in [r[1] for r in con.execute(f'PRAGMA table_info("{table}")')]:
                try: vals = con.execute(f'SELECT "{col}" FROM "{table}" LIMIT ?', (MAX_TABLE_ROWS_SCANNED,)).fetchall()
                except Exception: continue
                blob = b"\n".join(v[0] if isinstance(v[0], bytes) else str(v[0]).encode() for v in vals if v[0] not in (None, ""))
                if blob:
                    scan_bytes(f"{where}:{table}.{col}", blob, findings, context="content"); scanned = True
        # notes.tags etc: all notes columns except flds already scanned
        if "notes" in tables:
            for col in [r[1] for r in con.execute('PRAGMA table_info("notes")') if r[1] != "flds"]:
                try: vals = con.execute(f'SELECT "{col}" FROM notes LIMIT ?', (MAX_NOTES_SCANNED,)).fetchall()
                except Exception: continue
                blob = b"\n".join(v[0] if isinstance(v[0], bytes) else str(v[0]).encode() for v in vals if v[0] not in (None, ""))
                if blob: scan_bytes(f"{where}:notes.{col}", blob, findings, context="note-field")
    except Exception:
        return False  # partial structured scan: caller raw-scans instead
    finally:
        con.close()
    if scanned and not incomplete:
        # Structured result will be trusted (no raw fallback), so any
        # rows a cap skipped must be disclosed, not silently dropped.
        findings.extend(truncated)
    return scanned and not incomplete


def check(path):
    findings, unscanned = [], []
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        return {"file": path, "verdict": "unreadable", "error": str(e), "findings": []}
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        findings.append({"severity": "medium", "where": "(package)",
                         "indicator": f"very many entries ({len(infos)})",
                         "count": 1, "sample": "", "guidance": "Unusual package size."})
    total = sum(i.file_size for i in infos)
    if total > MAX_TOTAL_BYTES:
        findings.append({"severity": "medium", "where": "(package)",
                         "indicator": f"large uncompressed size ({total} bytes)",
                         "count": 1, "sample": "", "guidance": "Unusual package size."})
    names = [i.filename for i in infos]
    seen = set()
    for n in names:
        if n in seen:
            findings.append({"severity": "medium", "where": n,
                             "indicator": "duplicate zip entry name", "count": 1,
                             "sample": n,
                             "guidance": "Two files with one name; importers may pick either."})
        seen.add(n)
    if not any(n.startswith("collection.anki") for n in names):
        findings.append({"severity": "low", "where": "(package)",
                         "indicator": "no collection.anki* entry (not a standard deck package?)",
                         "count": 1, "sample": ", ".join(names[:5]), "guidance": ""})
    media_names = {}
    for info in infos:
        name = info.filename
        check_filename(name, findings)
        # Unix symlink entry: file-type bits in external attributes.
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            findings.append({"severity": "high", "where": name,
                             "indicator": "symlink entry in package", "count": 1,
                             "sample": name,
                             "guidance": "Link pointing outside the package."})
        if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_RATIO \
                and info.file_size > 1024 * 1024:
            findings.append({"severity": "medium", "where": name,
                             "indicator": "extreme compression ratio (zip-bomb heuristic)",
                             "count": 1, "sample": f"{info.file_size}/{info.compress_size}",
                             "guidance": "Tiny file expanding hugely."})
        if info.file_size > MAX_ENTRY_BYTES:
            # Unscanned content is medium, like zstd/unreadable entries:
            # "low" here let an unread entry yield minor-indicators-only
            # and CLI exit 0, i.e. near-clean for content never read.
            findings.append({"severity": "medium", "where": name,
                             "indicator": "content NOT scanned (entry too large, skipped)",
                             "count": 1, "sample": str(info.file_size),
                             "guidance": "This entry was not read at all; "
                                         "inspect it separately or split the deck "
                                         "and re-check before importing."})
            unscanned.append(name)
            continue
        try:
            raw = zf.read(info)  # duplicate names: read this entry, not the last
        except Exception as e:
            findings.append({"severity": "medium", "where": name,
                             "indicator": f"unreadable entry ({type(e).__name__})",
                             "count": 1, "sample": "", "guidance": ""})
            unscanned.append(name)
            continue
        data = maybe_decompress(name, raw, findings, unscanned)
        if data is None:
            continue
        if name == "media":
            try:
                parsed = json.loads(data.decode("utf-8"))
                if isinstance(parsed, dict):
                    media_names = parsed
                else:
                    raise ValueError
            except Exception:
                for i, mname in enumerate(protobuf_media_names(data)):
                    media_names[str(i)] = mname
            continue  # names checked below; raw index bytes are not content
        if name.startswith("collection.anki"):
            if not scan_collection_sqlite(name, data, findings):
                scan_bytes(name, data, findings, context="content")
            continue
        scan_bytes(name, data, findings, context="media")
    for key, media_name in media_names.items():
        if not isinstance(media_name, str):
            continue
        check_filename(media_name, findings, where=f"media[{key}]")
        ext = "." + media_name.rsplit(".", 1)[-1].lower() if "." in media_name else ""
        if ext in DANGEROUS_EXT:
            findings.append({"severity": "high", "where": f"media[{key}]",
                             "indicator": f"dangerous media type {ext}", "count": 1,
                             "sample": media_name,
                             "guidance": "Executable/web file disguised as deck media."})
        elif ext == ".svg":
            findings.append({"severity": "medium", "where": f"media[{key}]",
                             "indicator": "SVG media (can carry script)", "count": 1,
                             "sample": media_name, "guidance": "Check its content findings."})
    # Dedupe identical (where, indicator), summing counts.
    merged = {}
    for f in findings:
        k = (f["where"], f["indicator"], f["severity"])
        if k in merged:
            merged[k]["count"] += f["count"]
        else:
            merged[k] = dict(f)
    findings = sorted(merged.values(),
                      key=lambda f: ({"high": 0, "medium": 1, "low": 2}[f["severity"]],
                                     f["where"], f["indicator"]))
    summary = {s: sum(1 for f in findings if f["severity"] == s)
               for s in ("high", "medium", "low")}
    if summary["high"]:
        verdict = "do-not-import-without-review"
    elif summary["medium"]:
        verdict = "review-before-import"
    elif summary["low"]:
        verdict = "minor-indicators-only"
    else:
        verdict = "no-indicators-found (not a safety guarantee)"
    return {"file": path, "verdict": verdict, "entries": len(infos),
            "summary": summary, "unscanned_entries": unscanned,
            "limitations": [
                "Pattern scan only: obfuscated/novel payloads can pass.",
                "Does not check add-ons, deck source, or signatures.",
                "'No indicators' never means 'safe'; keep Anki updated."],
            "findings": findings}


def _clean(x):
    return "".join(c if c.isprintable() else "?" for c in str(x))
def render_text(report):
    lines = [f"File: {report['file']}", f"Verdict: {report['verdict']}"]
    if report["verdict"] == "unreadable":
        return "\n".join(lines + [f"Error: {report.get('error', '')}"])
    s = report["summary"]
    lines.append(f"Findings: {s['high']} high, {s['medium']} medium, {s['low']} low"
                 f"  (entries: {report['entries']})")
    if report["unscanned_entries"]:
        lines.append("NOT scanned: " + ", ".join(_clean(x) for x in report["unscanned_entries"]))
    for f in report["findings"]:
        lines.append(f"\n[{f['severity'].upper()}] {f['indicator']}  x{f['count']}")
        lines.append(f"  where: {_clean(f['where'])}")
        if f.get("sample"):
            lines.append(f"  sample: {f['sample']!r}")
        if f.get("guidance"):
            lines.append(f"  why it matters: {f['guidance']}")
    lines.append("\nLimits: " + " ".join(report["limitations"]))
    return "\n".join(lines)


def main(argv):
    args = [a for a in argv[1:] if a != "--text"]
    if len(args) != 1:
        print(__doc__)
        print("Usage: deck_trust_check.py [--text] file.apkg")
        return 2
    report = check(args[0])
    if "--text" in argv:
        print(render_text(report))
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["verdict"].startswith(("no-indicators", "minor-indicators")) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
