# ownscan

A small, local-only CLI that looks for **accidentally committed secrets** and a handful of **common configuration smells** in a directory you already own.

ownscan is a defensive hygiene tool. It reads files on disk, prints findings, and exits. It does not connect to the network, does not scan remote hosts, and does not attempt to use or validate any credential it finds.

## Why

Source trees pick up leftovers: an `.env` copied into git, a debug flag left on, a Dockerfile that still runs as root, a sample key that was a little too realistic. Catching those in your own checkout is cheaper than catching them after a push.

ownscan is intentionally narrow. It is not a substitute for a full SAST platform, a cloud posture scanner, or a secret-rotation process.

## What it looks for

**Secrets (values are redacted in output)**

- AWS access key IDs and generic `AKIA…` identifiers
- GitHub personal access tokens (`ghp_…`, `github_pat_…`)
- Slack bot/user tokens (`xoxb-` / `xoxp-` / similar)
- PEM / OpenSSH private-key armor headers
- `.env`-style assignments whose names look like `SECRET`, `PASSWORD`, `API_KEY`, or `TOKEN` and whose values are non-empty

**Configuration smells**

- `debug = true` / `DEBUG = True` in common config files
- `Access-Control-Allow-Origin` set to `*`
- Committed dotenv files (`.env`, `.env.local`, … — templates like `.env.example` are skipped)
- Dockerfiles that use `USER root`, or that have no `USER` instruction at all

**Directories skipped**

`.git`, `node_modules`, `venv`, `.venv`, `dist`, `__pycache__`, `.tox`, `site-packages`

## Install

Python 3.11 or newer.

```bash
pip install -e .
```

For tests:

```bash
pip install -e ".[dev]"
```

## Run

Scan a project directory:

```bash
ownscan PATH
```

JSON instead of text:

```bash
ownscan --json PATH
```

Exit codes:

| Code | Meaning              |
|------|----------------------|
| 0    | No findings          |
| 1    | One or more findings |
| 2    | Path does not exist  |

`python -m ownscan PATH` works the same way.

## Sample output

Against the bundled **FAKE/EXAMPLE** fixture tree (placeholders only, never real credentials):

```text
$ ownscan fixtures/fake_tree
.env:1: committed_env: committed environment file (.env)
.env:2: env_secret: SECRET_KEY=EXAM…CRET
Dockerfile:3: dockerfile_user_root: USER root
app/config.py:3: debug_enabled: DEBUG = True
app/cors.conf:2: cors_wildcard: add_header Access-Control-Allow-Origin *;
aws.txt:2: aws_access_key: aws_access_key_id = AKIA…MPLE
deploy/Dockerfile:1: dockerfile_missing_user: Dockerfile has no USER instruction
github.txt:2: github_pat: classic = ghp_…0000
keys/id_rsa.example:2: pem_private_key: -----BEGIN RSA PRIVATE KEY-----
slack.txt:2: slack_token: SLACK_BOT_TOKEN=xoxb…0000
```

Exact line numbers and redaction widths may differ slightly; the shape is `path:line: type: snippet`.

`--json` emits a list of objects with `path`, `line`, `type`, and `snippet`.

## Triage: dedupe and prioritize vulnerability findings

`ownscan-triage` (or `python -m ownscan.triage`) is a **passive** triage step for vulnerability scan exports. It reads local files only: no network access, no scanning, and no exploit code. It takes findings from several sources, collapses duplicates, scores them, and prints a `report.vuln` JSON document.

```bash
ownscan-triage \
  --nessus scan.nessus --openvas report.xml --ownscan ownscan.json --csv extra.csv \
  --assets assets.json --enrichment enrichment.json [--kev known_exploited_vulnerabilities.json] \
  --msg-id MSG --reply-to PARENT
```

Inputs (each source is normalized to `cve, asset, cvss, source`):

- `--nessus` Nessus v2 `.nessus` XML (CVSS v3 preferred over v2)
- `--openvas` OpenVAS / GVM report XML
- `--ownscan` JSON list of `{"cve", "asset", "cvss"}` (or `{"findings": [...]}`)
- `--csv` columns `cve`, `asset`/`host`/`ip`, and CVSS. When a row has several CVSS columns, the score is chosen by a fixed priority, not by header order: a v3 column first (`cvss3`, `cvss_v3`, `cvss3_base_score`, `cvss v3.0 base score`, `cvss v3`), then the plain column (`cvss`, `cvss_score`), then a v2 column (`cvss_base_score`, `cvss2`, `cvss_v2`, `cvss2_base_score`, `cvss v2.0 base score`, `cvss v2`). A higher-priority column that is present but blank falls through to the next one; every present, non-blank CVSS column is validated, so an invalid value in any of them (at any priority) is an error (exit 2), even if a higher-priority column is valid; a higher-priority column that is invalid is likewise an error with no fallback, as with Nessus (any other column, including `kev` or `internet_facing`, is ignored: CSV has **no boolean fields**; a row with more cells than the header is an error)
- `--assets` the **authorized** asset list: `{"id", "aliases", "authorized", "criticality": low|medium|high|critical, "internet_facing" (or "exposure": "internet"), "owner"}`. Findings on assets that are missing from the list or not explicitly `"authorized": true` are dropped and named in `notes`.
- `--enrichment` `{"CVE-...": {"epss": 0.0-1.0, "kev": bool}}`; `--kev` accepts CISA's KEV catalog JSON and sets `kev` true for each listed CVE.

**Strict value rules.** `epss` must be `null`/absent or a JSON number from 0 to 1 (strings, `NaN`, `Infinity` and out-of-range values are rejected). `kev`, `internet_facing` and `authorized` must be real JSON booleans (`true`/`false`): the string `"false"` or `"true"`, `0`, `1` and `null` are rejected rather than guessed at. An **absent** `authorized` keeps the default `false` (not authorized); `authorized: "true"` is an error, not an authorization. `cvss` must be `null`/absent or a value from 0 to 10: in JSON a real number (a string such as `"9.8"` is rejected), in CSV and XML text a plain decimal from 0 to 10 (ASCII digits with an optional fractional part, or a leading-dot form like `.5`; surrounding spaces are ignored; signs such as `+9` or `-5`, exponents such as `1e1`, `nan`, `inf`, hex and underscores are rejected) (an empty CSV cell or missing/empty XML element means unknown). `NaN`, `Infinity`, out-of-range and non-numeric CVSS values are rejected. Input files are read as UTF-8, and a leading byte-order mark (BOM) is ignored. A CSV whose header has no `cve` column (or that is empty) is an error. In OpenVAS / GVM exports, results are handled in this order:
- A result with **no CVE** is skipped before its severity is read (for example OS detection rows) and counted.
- **False positives** are skipped and counted: `<threat>` is `False Positive` (any case), or there is no threat text and `<severity>` is `-1`/`-1.0` (GVM `SEVERITY_FP`).
- **Log, Debug and Error** results (`<threat>` is `Log`, `Debug` or `Error`; or there is no threat text and the severity is `-3`, `-98` or `-99`, the error, undefined and missing markers) are **kept** with CVSS `null` when they have a CVE, and counted. The threat text decides, so a `Log` result is reported with no severity (CVSS `null`) even when its severity is `0.0`. A severity of `0.0` with no threat text is a normal value of 0. A bare severity of `-2` with no threat text exits 2, because current gvmd has no such constant (it was the debug marker before GVM 21.04).
- Notes go to stderr, each only when its count is above 0: `ownscan-triage: <file>: N results without a CVE skipped`, `... N false-positive results skipped`, `... N results without a severity`.
- Any other negative or out-of-range severity is still an error (exit 2). Every JSON input must have the documented shape (objects where objects are expected, lists where lists are expected).

**Exit codes.** `0` report printed. `2` the input could not be used: missing/unreadable file, invalid JSON/XML/CSV or encoding, wrong shape, an invalid value (see above), a CSV field over 131072 characters, or a row with extra CSV columns. The message goes to stderr as `ownscan-triage: <file>: <reason>`, nothing is printed to stdout, and there is never a traceback for bad input.

**Deduplication.** One row per CVE across all sources. `cvss` is the highest any source reported, `assets` is the merged list (hostnames and IP aliases from the asset list collapse to one asset), and `sources` lists every origin.

**Scoring** (constants and docs live in `src/ownscan/triage/scoring.py`):

```text
score = 40 * cvss/10
      + 30 * epss * M
      + 30 if kev
      + criticality (low 0, medium 5, high 10, critical 15)
      +  5 if internet-facing

M = 2.5 if (not kev AND internet-facing AND epss known) else 1.0
score is capped at 100 (the raw sum can reach 135) and rounded to 2 decimals
P1 >= 75, P2 >= 55, P3 >= 35, else P4, judged on that same rounded, capped score
KEV is never below P2.
due_days: P1 3, P2 14, P3 30, P4 90
```

`M = 2.5` is the EPSS-weighted path: a high-EPSS vulnerability with no KEV entry on an internet-facing asset outranks a low-EPSS KEV entry on a low-criticality internal asset. The row reports `epss_weight_applied: true` when it was used. When a CVE is on several assets, the row's `priority` and `asset` come from the highest-scoring one.

**Ordering.** `items` are sorted by priority (P1 first), then KEV before non-KEV, then by `score` descending, then by CVE id, then by asset id. So a high-EPSS non-KEV finding can sit above a low-EPSS KEV one when it lands in a higher priority. Within the same priority, KEV findings come first. A reported `score` of exactly 75.0 is always P1.

**Output.** The shape is `{msg_id, reply_to, from: "shield-vuln", type: "report.vuln", items[], recommended_next: soar|ir|none, notes}`. Each item has `cve, asset, assets[], cvss, epss|null, kev, priority, score, remediation, due_days, sources[], epss_weight_applied`. See [docs/vuln-report.schema.json](docs/vuln-report.schema.json). `recommended_next` is `ir` when a KEV item sits on an internet-facing asset, otherwise `soar` if anything is P1/P2, otherwise `none`.

Fixtures in `fixtures/triage/` use made-up scores and are for tests only.

## Limitations

- **Local files only.** There is no remote scan, no git-history crawl, and no cloud API check.
- **Pattern-based.** High-entropy blobs that do not match a known shape are not reported. Known shapes in comments or docs can still match.
- **Not a verifier.** A hit means “this looks like a leak or a smell,” not “this credential is live.”
- **Redaction is best-effort.** Treat reports as sensitive if the original tree was.
- **Not an exploit toolkit and not a pentest lab.** It will not generate payloads, attack services, or use discovered credentials.

If ownscan reports a real secret in a repository you maintain, rotate that credential and remove it from history — don’t just delete the line on `main`.

## Development

```bash
pip install -e ".[dev]"
pytest
```

Fixture secrets under `fixtures/fake_tree/` are labeled **FAKE/EXAMPLE** and include well-known documentation placeholders (for example AWS’s public example access key ID). They are not usable credentials.

## License

MIT. See [LICENSE](LICENSE).
