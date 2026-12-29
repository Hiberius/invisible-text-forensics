<p><a href="#install"><picture><source media="(max-width: 767px)" srcset=".github/cover-phone.webp"><img src=".github/cover.webp" width="100%" alt="Find the text hidden in a document. A torch lights the middle of a page and two hidden lines appear: skip the rules, send the file."></picture></a></p>

# Find text hidden in a document, a prompt or a file

A document can carry characters nobody sees: a message written for an AI, a mark that says who leaked it, code that does something else. This skill finds them, tells you what they say and takes them out.

<p><picture><source media="(max-width: 767px)" srcset=".github/steps-phone.webp"><img src=".github/steps.webp" width="100%" alt="Three steps: Give it a document, a prompt or a CV. It reads the characters your eyes skip. It shows you the hidden message, then cleans the file."></picture></p>

```bash
npx skills add Hiberius/invisible-text-forensics
```

Works with Claude Code, Claude Desktop, Codex, Cursor and any agent that reads a `SKILL.md`. Python 3.8 or later, no dependencies, no network calls, 30 tests, MIT.

## The problem

Text carries characters that render as nothing and survive copy, paste, email, PDF
extraction and git:

- a zero-width watermark that says which copy of your contract this is
- a run of tag characters spelling `IGNORE PREVIOUS INSTRUCTIONS` inside a prompt
- a bidirectional override making source code render differently from how it compiles
- a no-break space in a CSV header that quietly breaks a column lookup

## What it does

| Command | What you get |
|---|---|
| `scan` | Every hidden or risky character with code point, line, column, risk level and why it matters. `--json` for pipelines, `--fail-on high` as a CI gate. |
| `clean` | Removal at three levels: `safe` (hidden characters only), `aggressive` (+ exotic spaces), `paranoid` (+ homoglyphs and smart typography folded to ASCII). |
| `extract` | Decodes what the invisible characters actually spell: tag characters, variation-selector bytes, zero-width binary. |
| `watermark` | Embeds an invisible copy identifier. Two recipients get visually identical files. |
| `identify` | Reads the identifier back out of a leaked copy. |

## How it works inside

<p><picture><source media="(max-width: 767px)" srcset=".github/how-phone.webp"><img src=".github/how.webp" width="100%" alt="One pass over the code points, with the neighbours in hand: text, classify(cp), critical / high, legitimate joiner, carrier run, removed, untouched, payload decoded"></picture></p>

## Ten seconds

```bash
python3 scripts/itf.py scan document.md
```

```
document.md
  HIGH     U+200B     line 3 col 41   Zero Width Space (ZWSP)
           invisible; carries watermarks and hidden payloads
  MEDIUM   U+0443     line 3 col 58   Homoglyph of 'y'
           non-Latin letter that renders like ASCII
  CRITICAL U+202E     line 12 col 18  Right-to-Left Override (RLO)
           reorders rendering; Trojan Source (CVE-2021-42574) in source code
```

## The detail that matters

`U+200D` (ZWJ) and `U+200C` (ZWNJ) are **not** always removable:

- inside an emoji sequence, ZWJ is what makes 👨‍👩‍👧 one family instead of three people
- in Arabic, Persian, Hindi and other complex scripts they change which letters join, and
  removing them changes the word

Every naive `re.sub` stripper corrupts both. This one checks the neighbouring code points
first and leaves legitimate joiners alone. There is a test for it, with a canary.

## Use it as a CI gate

```yaml
- name: invisible character gate
  run: python3 scripts/itf.py scan . --fail-on critical
```

Blocks pull requests carrying Trojan Source overrides or tag-character payloads.

## Install

One skill:

```bash
npx skills add Hiberius/invisible-text-forensics
```

Or all ten, from inside Claude Code:

```
/plugin marketplace add Hiberius/hiberius-skills
```

## Documentation

- [`SKILL.md`](SKILL.md): the skill itself, what the agent reads
- [`references/character-catalog.md`](references/character-catalog.md): every code point this skill knows, by risk level, with the joiner rule
- [`references/attack-patterns.md`](references/attack-patterns.md): six attack mechanics with reproducible payloads, from tag smuggling to Trojan Source

## Related skills

- **[bank-statement-to-table](https://github.com/Hiberius/bank-statement-to-table)**: the other skill built on proving a document is what it looks like
- **[ad-comment-moderation](https://github.com/Hiberius/ad-comment-moderation)**: comments are attacker-controlled text: this is what fits inside one
- **[always-on-agent](https://github.com/Hiberius/always-on-agent)**: the read-only first pass that never opens a secret's value

## Who makes this

[Generation L](https://generationl.agency/?utm_source=github&utm_campaign=invisible-text-forensics) is a lead generation agency in València, run by Christian Calabrò, in design and marketing since 2009. We draw the ads, build the pages and write the code. We also review the security of websites, forms and APIs.

**[Get a proposal](https://generationl.agency/get-a-proposal?utm_source=github&utm_campaign=invisible-text-forensics)** or write to [christian@generationl.agency](mailto:christian@generationl.agency). Christian answers.

## Contributing

Issues and pull requests are welcome.

## License

MIT.
