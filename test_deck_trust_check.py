#!/usr/bin/env python3
"""Light tests on synthetic packages built here — no real decks, no network.
Covers legacy layout, modern zstd layout, template-vs-field calibration,
obfuscation, and crafted filenames."""
import contextlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import zipfile

import deck_trust_check
from deck_trust_check import check, render_text

PASSED = []


def scenario(name, fn):
    fn()
    PASSED.append(name)


def make_db(notes_flds, models=None, decks=None, models_raw=None):
    with tempfile.NamedTemporaryFile(suffix=".anki21", delete=False) as tmp:
        db_path = tmp.name
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, flds TEXT)")
    con.execute("CREATE TABLE col (models TEXT, decks TEXT)")
    con.executemany("INSERT INTO notes (flds) VALUES (?)", [(f,) for f in notes_flds])
    con.execute("INSERT INTO col VALUES (?, ?)",
                [models_raw if models_raw is not None else json.dumps(models or {}),
                 json.dumps(decks or {})])
    con.commit()
    con.close()
    with open(db_path, "rb") as fh:
        data = fh.read()
    os.unlink(db_path)
    return data


def make_db_from(setup):
    """DB bytes from a setup(con) callback, for schemas make_db can't express."""
    with tempfile.NamedTemporaryFile(suffix=".anki21", delete=False) as tmp:
        db_path = tmp.name
    con = sqlite3.connect(db_path)
    setup(con)
    con.commit()
    con.close()
    with open(db_path, "rb") as fh:
        data = fh.read()
    os.unlink(db_path)
    return data


def make_apkg(path, notes_flds, media_map, media_blobs, models=None):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("collection.anki21", make_db(notes_flds, models))
        zf.writestr("media", json.dumps(media_map))
        for name, blob in media_blobs.items():
            zf.writestr(name, blob)


def indicators(r):
    return {f["indicator"] for f in r["findings"]}


def zstd_compress(data):
    exe = shutil.which("zstd")
    if not exe:
        return None
    return subprocess.run([exe, "-cq"], input=data,
                          capture_output=True, check=True).stdout


def varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def protobuf_media(names):
    out = b""
    for name in names:
        entry = b"\x0a" + varint(len(name)) + name.encode()  # field1: name
        out += b"\x0a" + varint(len(entry)) + entry           # field1: entry
    return out


def main():
    with tempfile.TemporaryDirectory() as td:
        def clean():
            p = os.path.join(td, "clean.apkg")
            make_apkg(p, ["capital of Morocco\x1fRabat", "2+2\x1f4"],
                      {"0": "diagram.png"}, {"0": b"\x89PNG\r\n\x1a\nfake"})
            r = check(p)
            assert r["verdict"].startswith("no-indicators"), r
            assert r["unscanned_entries"] == [], r
        scenario("clean legacy deck", clean)

        def hostile():
            p = os.path.join(td, "hostile.apkg")
            make_apkg(p, [
                'q\x1f<iframe src="evil.html"></iframe>',
                'q\x1f<a href="javascript:alert(1)">x</a> '
                '<img src=x onerror="fetch(\'http://127.0.0.1:8765/x\')">',
                'q\x1fsee https://example.invalid/page',
            ], {"0": "payload.html", "1": "pic.svg"},
                {"0": b"<script>1</script>", "1": b"<svg onload=alert(1)>"})
            r = check(p)
            assert r["verdict"] == "do-not-import-without-review", r
            for expected in ["iframe tag", "dangerous media type .html",
                             "SVG media (can carry script)", "external http(s) link",
                             "localhost/internal API reference"]:
                assert expected in indicators(r), (expected, indicators(r))
            assert any("javascript:" in i for i in indicators(r)), indicators(r)
            assert any("event handler" in i for i in indicators(r)), indicators(r)
            # script in media is high; findings carry plain-language guidance
            assert all(f.get("guidance") for f in r["findings"]
                       if f["severity"] == "high"), r["findings"]
            assert "Verdict:" in render_text(r)
        scenario("hostile legacy deck + guidance + text report", hostile)

        def legit_template_js():
            # Popular legitimate decks run JS in card templates: review, not ban.
            models = {"1": {"css": ".card{color:#111}",
                            "tmpls": [{"qfmt": "{{Front}}<script>var t=Date.now()</script>",
                                       "afmt": "{{Back}}"}]}}
            p = os.path.join(td, "template.apkg")
            make_apkg(p, ["q\x1fa"], {}, {}, models=models)
            r = check(p)
            assert r["verdict"] == "review-before-import", r
            assert r["summary"]["high"] == 0, r
            assert any("card-templates" in f["where"] for f in r["findings"]), r
        scenario("legit template JS calibrated to review", legit_template_js)

        def obfuscation_and_bridge():
            p = os.path.join(td, "obfuscated.apkg")
            make_apkg(p, [
                'q\x1f<a href="java&#x73;cript:alert(1)">x</a>',  # note: entity in scheme
                'q\x1f<img src=x onerror=alert(1)>',              # unquoted handler
                "q\x1f<script>pycmd('x');fetch('http://192.168.1.5/')</script>",
                'q\x1f<iframe srcdoc="<b>x</b>"></iframe>',
            ], {}, {})
            r = check(p)
            assert r["verdict"] == "do-not-import-without-review", r
            inds = indicators(r)
            assert any("event handler" in i for i in inds), inds
            assert "Anki JS bridge call (pycmd/bridgeCommand)" in inds, inds
            assert "private-network address" in inds, inds
            assert "srcdoc attribute" in inds, inds
            assert any("javascript:" in i for i in inds), inds  # entity-obfuscated
        scenario("unquoted handler / bridge / private IP / srcdoc", obfuscation_and_bridge)

        def minor_only():
            p = os.path.join(td, "minor.apkg")
            make_apkg(p, ['q\x1fsee https://example.invalid/ref'], {}, {})
            r = check(p)
            assert r["verdict"] == "minor-indicators-only", r
        scenario("external link only = minor tier", minor_only)

        def crafted_names():
            p = os.path.join(td, "names.apkg")
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("collection.anki21", make_db(["q\x1fa"]))
                zf.writestr("..\\escape.txt", b"x")          # backslash traversal
                zf.writestr("C:\\evil.txt", b"x")            # drive letter
                zf.writestr("dup.txt", b"1")
                zf.writestr("dup.txt", b"2")                 # duplicate entry
                info = zipfile.ZipInfo("link.png")
                info.external_attr = 0o120777 << 16          # symlink
                zf.writestr(info, b"/etc/passwd")
            r = check(p)
            inds = indicators(r)
            assert any("traversal" in i for i in inds), inds
            assert "duplicate zip entry name" in inds, inds
            assert "symlink entry in package" in inds, inds
        scenario("backslash/drive/duplicate/symlink entries", crafted_names)

        def modern_layout():
            # Modern export: zstd collection + zstd protobuf media + zstd blobs.
            db = make_db(['q\x1f<iframe src="evil"></iframe>'])
            media_idx = protobuf_media(["photo.png", "payload.exe"])
            blob = b"<script>alert(1)</script>"
            parts = [zstd_compress(x) for x in (db, media_idx, blob)]
            p = os.path.join(td, "modern.apkg")
            with zipfile.ZipFile(p, "w") as zf:
                if all(parts):
                    zf.writestr("collection.anki21b", parts[0])
                    zf.writestr("media", parts[1])
                    zf.writestr("0", parts[2])
                else:  # no zstd CLI here: fake frames must read as NOT SCANNED
                    zf.writestr("collection.anki21b", b"\x28\xb5\x2f\xfd" + db)
                    zf.writestr("media", b"\x28\xb5\x2f\xfd" + media_idx)
            r = check(p)
            if all(parts):
                assert r["unscanned_entries"] == [], r
                assert "iframe tag" in indicators(r), r
                assert "dangerous media type .exe" in indicators(r), r
            else:
                assert not r["verdict"].startswith("no-indicators"), r
                assert r["unscanned_entries"], r
            assert r["verdict"] == "do-not-import-without-review" or r["unscanned_entries"], r
        scenario("modern zstd+protobuf layout actually scanned", modern_layout)

        def unscanned_never_clean():
            # Corrupt zstd frame: decoder fails -> explicit NOT SCANNED, never clean.
            p = os.path.join(td, "corrupt.apkg")
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("collection.anki21b", b"\x28\xb5\x2f\xfdgarbagegarbage")
            r = check(p)
            assert not r["verdict"].startswith("no-indicators"), r
            assert "collection.anki21b" in r["unscanned_entries"], r
        scenario("undecodable content never reported clean", unscanned_never_clean)

        def junk():
            p = os.path.join(td, "junk.apkg")
            with open(p, "wb") as fh:
                fh.write(b"not a zip")
            assert check(p)["verdict"] == "unreadable"
        scenario("unreadable file", junk)

        def partial_structured_scan_never_clean():
            # Regression: notes scanned OK but col.models unparseable used to
            # suppress the raw-byte fallback, so payload in the DB outside
            # note fields was reported "no indicators" without being read.
            p = os.path.join(td, "badmodels.apkg")
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("collection.anki21", make_db(
                    ["q\x1fa"],
                    models_raw="{bad <script>pycmd('x')</script>"))
            r = check(p)
            assert not r["verdict"].startswith("no-indicators"), r
            assert "Anki JS bridge call (pycmd/bridgeCommand)" in indicators(r), r
            # Same class: payload only in col.decks (deck description),
            # models valid and notes clean, must not read as clean either.
            p = os.path.join(td, "deckdesc.apkg")
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("collection.anki21", make_db(
                    ["q\x1fa"],
                    decks={"1": {"name": "d",
                                 "desc": '<iframe src="evil"></iframe>'}}))
            r = check(p)
            assert not r["verdict"].startswith("no-indicators"), r
            assert "iframe tag" in indicators(r), r
        scenario("partial structured scan never reported clean",
                 partial_structured_scan_never_clean)

        def oversized_entry_never_minor():
            # Regression: an entry over MAX_ENTRY_BYTES was skipped with
            # severity "low" only, so a deck whose sole finding was an
            # UNSCANNED entry got verdict "minor-indicators-only" and CLI
            # exit 0 -- unlike zstd/unreadable unscanned content (medium).
            # Patch the cap down instead of building a real 64MB entry;
            # the branch taken is identical. Payload inside proves the
            # bytes really were not read (no iframe finding may appear).
            p = os.path.join(td, "oversized.apkg")
            blob = b'<iframe src="evil"></iframe>' + b"x" * 4096
            make_apkg(p, ["q\x1fa"], {"0": "lecture.mp4"}, {"0": blob})
            old_cap = deck_trust_check.MAX_ENTRY_BYTES
            deck_trust_check.MAX_ENTRY_BYTES = 1024
            try:
                r = check(p)
                with contextlib.redirect_stdout(io.StringIO()):
                    cli_exit = deck_trust_check.main(["deck_trust_check.py", p])
            finally:
                deck_trust_check.MAX_ENTRY_BYTES = old_cap
            assert "0" in r["unscanned_entries"], r
            assert "iframe tag" not in indicators(r), r  # truly not read
            assert r["verdict"] == "review-before-import", r
            assert r["summary"]["medium"] >= 1, r
            assert cli_exit == 1, cli_exit
        scenario("oversized unscanned entry never minor/exit-0",
                 oversized_entry_never_minor)

        def scan_limits_never_silent():
            # Regression: the structured SQLite scan capped its reads
            # (notes LIMIT 200000, templates/notetypes LIMIT 10000,
            # col LIMIT 1) with no disclosure, so a payload past a cap
            # yielded "no-indicators-found" and CLI exit 0 for content
            # never read -- the same false-clean class as the oversized
            # entry. Patch the caps down instead of building 200k notes;
            # the branch taken is identical. Payload past each cap proves
            # those rows really were not read (no iframe finding), yet
            # the verdict must be review-before-import / exit 1 with a
            # medium finding naming what was truncated. Exactly at a
            # cap, a clean deck must stay clean.
            payload = '<iframe src="evil"></iframe>'
            caps = {"MAX_NOTES_SCANNED": 3, "MAX_TABLE_ROWS_SCANNED": 2}
            saved = {k: getattr(deck_trust_check, k, None) for k in caps}
            for k, v in caps.items():
                setattr(deck_trust_check, k, v)

            def run(name, setup):
                p = os.path.join(td, name)
                with zipfile.ZipFile(p, "w") as zf:
                    zf.writestr("collection.anki21", make_db_from(setup))
                    zf.writestr("media", "{}")
                return p, check(p)

            def assert_truncated(name, setup, table):
                p, r = run(name, setup)
                assert "iframe tag" not in indicators(r), r  # truly not read
                assert r["verdict"] == "review-before-import", r
                assert r["summary"]["medium"] >= 1, r
                assert any("NOT scanned" in f["indicator"]
                           and table in f["indicator"] + f["where"]
                           for f in r["findings"]), r
                with contextlib.redirect_stdout(io.StringIO()):
                    assert deck_trust_check.main(
                        ["deck_trust_check.py", p]) == 1

            def notes_setup(n_clean, extra=None):
                def setup(con):
                    con.execute("CREATE TABLE notes "
                                "(id INTEGER PRIMARY KEY, flds TEXT)")
                    con.execute("CREATE TABLE col (models TEXT, decks TEXT)")
                    rows = [("q\x1fa",)] * n_clean
                    if extra:
                        rows.append((extra,))
                    con.executemany("INSERT INTO notes (flds) VALUES (?)", rows)
                    con.execute("INSERT INTO col VALUES ('{}', '{}')")
                return setup

            def col_setup(second_row):
                def setup(con):
                    con.execute("CREATE TABLE notes "
                                "(id INTEGER PRIMARY KEY, flds TEXT)")
                    con.execute("CREATE TABLE col (models TEXT, decks TEXT)")
                    con.execute("INSERT INTO notes (flds) VALUES ('q\x1fa')")
                    con.execute("INSERT INTO col VALUES ('{}', '{}')")
                    if second_row:
                        con.execute(
                            "INSERT INTO col VALUES ('{}', ?)",
                            (json.dumps({"1": {"desc": payload}}),))
                return setup

            def table_setup(table, n_clean, extra=None):
                def setup(con):
                    con.execute("CREATE TABLE notes "
                                "(id INTEGER PRIMARY KEY, flds TEXT)")
                    con.execute("INSERT INTO notes (flds) VALUES ('q\x1fa')")
                    con.execute(f"CREATE TABLE {table} "
                                "(id INTEGER PRIMARY KEY, config BLOB)")
                    rows = [(b"clean",)] * n_clean
                    if extra:
                        rows.append((extra,))
                    con.executemany(
                        f"INSERT INTO {table} (config) VALUES (?)", rows)
                return setup

            try:
                # col first: its cap (1 row) needs no patching, so this
                # fails on the unfixed code with a clean verdict.
                assert_truncated("col_over.apkg", col_setup(True), "col")
                assert_truncated("notes_over.apkg",
                                 notes_setup(3, f"q\x1f{payload}"), "notes")
                for table in ("templates", "notetypes"):
                    assert_truncated(f"{table}_over.apkg",
                                     table_setup(table, 2, payload.encode()),
                                     table)
                # Exactly at each cap: clean stays clean, no disclosure.
                for name, setup in [
                        ("notes_at.apkg", notes_setup(3)),
                        ("col_at.apkg", col_setup(False)),
                        ("templates_at.apkg", table_setup("templates", 2)),
                        ("notetypes_at.apkg", table_setup("notetypes", 2))]:
                    _, r = run(name, setup)
                    assert r["verdict"].startswith("no-indicators"), r
                    assert r["findings"] == [], r
            finally:
                for k, v in saved.items():
                    if v is None:
                        delattr(deck_trust_check, k)
                    else:
                        setattr(deck_trust_check, k, v)
        scenario("silent scan limits never clean/minor/exit-0",
                 scan_limits_never_silent)

    print(f"test_deck_trust_check.py: {len(PASSED)}/{len(PASSED)} scenarios passed")
    for name in PASSED:
        print(f"  - {name}")


if __name__ == "__main__":
    main()
