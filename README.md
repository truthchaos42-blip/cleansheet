# CleanSheet

Zero-upload, in-browser **CSV / TSV / XLSX PII scrubber**, **Excel formula-injection neutralizer**, and **hidden XLSX ghost-part stripper** with zero external dependencies.

- **Live Demo:** https://devineai.dev/cleansheet/
- **Built by:** Gary Hackney ([Devine AI](https://devineai.dev/))
- **License:** MIT

## Why It Exists

Free online file converters and spreadsheet tools often upload raw financial or payroll data to third-party servers. CleanSheet runs 100% locally in browser memory under a strict Content Security Policy (`default-src 'none'; connect-src 'none'; form-action 'none'; style-src-attr 'none'`), so the browser itself refuses any outbound network call after load.

You can verify this directly by loading the page, turning on Airplane Mode, and scrubbing a file (or clicking **Load Synthetic Payroll Sheet**).

## What It Does

- **PII & Secret Detection:** Flags and deterministically masks SSNs (including split-column SSNs), EINs, ABA routing/account numbers, and related sensitive fields in CSV, TSV, and XLSX files.
- **Formula-Injection / DDE Neutralization:** Neutralizes leading formula triggers (`=`, `+`, `-`, `@`, tab/CR tricks) while preserving legitimate negative/positive accounting literals.
- **XLSX Ghost-Part Stripping & Hardening:** Rebuilds `sharedStrings.xml` cleanly, drops hidden comments/pivot caches/custom XML parts via an OPC allowlist, rejects legacy OLE2 `.xls` / macro `.xlsm` workbooks, blocks Zip-Slip traversal, caps deflate expansion against ZIP bombs, and parses XML strictly (blocking DTD / Billion Laughs and nesting depth > 64).
- **Safe Output Filenames:** Sanitizes path traversal, BiDi override characters, and Windows reserved device names (`CON`, `NUL`, etc.).

## Honest Limitations

- Designed for born-digital `.csv`, `.tsv`, and `.xlsx` files up to **25 MB** (legacy binary `.xls` and macro `.xlsm` files are intentionally rejected).
- Rule-based deterministic scrubbing reduces accidental leaks; always review the **Masked Preview** before sharing regulated documents.
- Preview is capped at 100 rows × 50 cols × 200 chars per cell for UI safety, while the downloaded output scrubs the full file.

## Run Locally & Self-Host

Zero build step and zero `npm install` required. Serve the directory with any static HTTP server:

```bash
# Python
python3 -m http.server 8080

# or Node
npx serve .
```

The included `_headers` file enforces the strict CSP on Cloudflare Pages / Netlify-compatible static hosts.

## Tests

Requires Node.js 22+ (uses built-in `node:test`):

```bash
node --test tests/*.test.mjs
```

All 18 deterministic security and parsing tests cover formula-injection bypasses, UTF-16 BOM / unclosed quotes, filename sanitization, ZIP bomb & Zip-Slip rejection, DTD/Billion Laughs rejection, strict CSP `_headers`, zero `fetch()` / forbidden DOM sinks, and UI element wiring.

## Security Policy

Report suspected bypasses or vulnerabilities to `gary@devineai.dev` with a minimal synthetic reproduction case (never send real PII).
