# mC0de Project Audit v1.0.4

Local project scanner and codebase health auditor. Free, read-only, offline CLI for Node.js 18+.

## Features
- **Quick / Full / Release modes** — everyday checks, comprehensive health audit, or pre-distribution readiness.
- **Technology detection** — Node/TS and common frameworks, WordPress plugins & themes, Python, Go, Rust, static sites, Docker, monorepos, and useful generic audits for unknown trees.
- **Bounded filesystem scan** — depth/file/read/deadline limits; no symlink following; default dependency/cache excludes; `.gitignore` subset + `.mc0deignore`.
- **Actionable findings** — stable rule IDs, severity, recommendations, category health — not an arbitrary 0–100 score.
- **Safe exports** — TXT, JSON, HTML, and CSV with path redaction, formula-injection protection, and incomplete-audit disclosure. Destinations are created exclusively; existing files are never replaced.
- **Zero runtime dependencies** — single-file CommonJS CLI; MIT licensed.

## Install / run
From this folder (source ZIP):

```bash
node mc0de-project-audit.cjs
node mc0de-project-audit.cjs .
node mc0de-project-audit.cjs full ./my-project
node mc0de-project-audit.cjs release . --format html --output ./audit.html
node mc0de-project-audit.cjs full . --json
```

Install from npm:

```bash
npx mc0de-project-audit full .
npm install -g mc0de-project-audit
```

## Interactive menu
`1` Quick · `2` Full · `3` Release · `4` Help · `5` Exit

Non-TTY sessions do not prompt; default is Full Audit of the current directory when a mode/path is omitted as documented for CLI use.

## Options
`--mode` `--output` `--format` `--include` `--exclude` `--max-files` `--max-depth` `--max-file-size` `--max-total-read` `--timeout` `--large-file-threshold` `--ignore-file` `--include-hidden` `--include-generated` `--respect-gitignore` `--no-gitignore` `--allow-partial-export` `--fail-on` `--quiet` `--json` `--no-color` `--help` `--version`

Defaults: max files 50,000 · max dirs 20,000 · depth 30 · per-file read 2 MiB · total read 100 MiB · large-file threshold 10 MiB · deadline 120s · fail-on `medium`.

### Precedence
Positional `quick|full|release` and `--mode` must agree if both are set (default **full**). `--exclude`, default directory excludes, and ignore files apply before analysis. `--include` keeps only matching files. `--include-generated` re-includes default-excluded trees such as `node_modules` / `dist`. `bin/` is kept for CLI packages; `vendor/` stays excluded by default for dependency trees.

### Ignore-pattern subset
Supports comments, negation (`!`), directory suffix (`/`), leading-slash anchoring, `*` / `?` / `**`, nested `.gitignore` and `.mc0deignore`. Not a full Git pathspec implementation (character classes and some edge cases omitted).

## Exit codes
- **0** — completed; no findings at/above `--fail-on`
- **1** — invalid arguments, fatal error, or export failure
- **2** — findings at/above threshold, or **incomplete** audit (`--fail-on none` still yields 2 when incomplete)

## Report formats
`--format html|json|csv|txt` with `--output`. Existing destinations are never replaced (including prior reports); choose another filename or delete the file yourself. Symlink export targets that already exist are refused the same way. Incomplete audits require `--allow-partial-export` for file writes (JSON stdout may still describe incomplete status). HTML reports are self-contained (no CDN).

## Severity
`CRITICAL` · `HIGH` · `MEDIUM` · `LOW` · `INFO`

## Category status
Exact order: not examined / incomplete → `Not Examined` or `Unverified`; `failedChecks > 0` → `Improvements Recommended`; `passedChecks > 0` and no failures → `Healthy`; examined with zero applicable checks → `Examined — No Issues Detected`. `Healthy` is impossible when `passedChecks = 0`.

## CI example

```bash
node mc0de-project-audit.cjs full . --fail-on high --format json --output ./audit.json || code=$?
# treat exit 2 as gate failure in CI
```

## Privacy & read-only design
- Never modifies project source, never installs packages, never runs project scripts/builds/tests/Git.
- Never loads project config as executable JavaScript.
- Reports use project-relative paths; home/absolute roots are redacted.
- Environment values and private-key contents are not exported.
- No network, telemetry, accounts, or scan history.

## Known limitations
- Static inspection only — does not certify security, builds, or WordPress.org submission.
- No CVE / registry / secret-entropy / license-compatibility engines (see sibling mC0de utilities).
- YAML/TOML/XML are not fully parsed; unsupported checks are labeled.
- npm pack contents are estimated without running `npm pack` (lifecycle scripts may execute under real npm pack).
- Path components are lstat-validated and final opens use `O_NOFOLLOW` where available; Linux may also check `/proc/self/fd`. Intermediate-symlink TOCTOU between lstat and open is not fully eliminable on every platform.
- Cancellation/deadlines are checked between async yields; an in-flight OS `readdir`/`read` cannot always be aborted immediately.
- Ignore-file discovery shares the same directory/entry/depth/read/deadline budgets as the main scan (counters are not reset between stages) and enumerates directories incrementally via `opendir` rather than preloading full listings.
- Exports inside a project must use `mc0de-project-audit-report.*` names; destinations are created exclusively and never overwrite an existing file.
- Line counts are approximate physical lines from bounded reads, not executable LOC.

## Requirements
Node.js 18+. Windows, macOS, and Linux.

## License
MIT — see `LICENSE.txt`. Free developer tools at [mc0de.com](https://mc0de.com/).

## Links

- Website: [mc0de.com](https://mc0de.com/)
- Source code: [github.com/ximoex/mc0de-project-audit](https://github.com/ximoex/mc0de-project-audit)
- npm: [npmjs.com/package/mc0de-project-audit](https://www.npmjs.com/package/mc0de-project-audit)

© 2026 mC0de. Released under the MIT License.
