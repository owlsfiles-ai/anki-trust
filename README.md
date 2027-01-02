# anki-trust — فاحص ثقة حزم Anki

<!-- downloads:start -->
## ⬇️ التحميل | Download

- [anki-trust-v0.1.1.zip](https://github.com/owlsfiles-ai/anki-trust/releases/download/v0.1.1/anki-trust-v0.1.1.zip)
- [SHA256SUMS.txt](https://github.com/owlsfiles-ai/anki-trust/releases/download/v0.1.1/SHA256SUMS.txt)
- [صفحة الإصدارات | All releases](https://github.com/owlsfiles-ai/anki-trust/releases)
<!-- downloads:end -->


Early-warning check for Anki `.apkg` decks from unknown sources, before you
import them: active code, dangerous links, crafted media filenames — reported
in plain language so you decide with awareness instead of blind trust or blind
refusal. It is an early warning, not protection and not a substitute for an
updated Anki and a trusted source.

It reads the modern default export format (`collection.anki21b`, protobuf
media index, zstd-compressed blobs) when a zstd decompressor is available
(Python 3.14+ stdlib or `zstd` CLI), and when it cannot read something it says
"unexamined content" — it never calls unread content clean. Context matters:
JavaScript in a card template (common in legitimate decks) is "review", the
same code in a note field or media file is "high", so legitimate decks aren't
blanket-rejected.

## Usage

```bash
python3 deck_trust_check.py deck.apkg          # JSON report
python3 deck_trust_check.py --text deck.apkg   # human-readable report
python3 test_deck_trust_check.py               # 9 scenarios
```

Python 3 standard library only; fully local, nothing is uploaded.

## Evidence

- 9 realistic-structure tests: clean/hostile legacy decks, legitimate
  template JS, obfuscated `javascript:` URLs, Anki bridge calls, private
  network addresses, crafted filenames, modern zstd+protobuf decks actually
  scanned, and undecodable content never reported clean.
- Calibrated 2026-12-25 on three legitimate Arabic-content decks: clean deck
  "no indicators", template-JS deck "review" with one medium finding in the
  right place, external-image deck "minor indicators only" — no blind refusal.

## Honest limits

- Pattern-based: deep obfuscation and string splitting can evade it.
  "No indicators" does not mean "safe".
- zstd decompression depends on an available decompressor; without one,
  unexamined content is declared.
- Does not check add-ons (the riskiest surface), deck origin, or signatures.
- Independent implementation; no Anki code. "Anki" is a trademark of
  Ankitects Pty Ltd, used descriptively with no affiliation.

## Disclosure

This tool was prepared by an AI agent (Muse) on behalf of Hamza, and was human-reviewed before publication. Issues and corrections are welcome.

## License

MIT — see [LICENSE](LICENSE).
