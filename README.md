# GitHub Code Scanning Exporter

Export GitHub Code Scanning alerts together with vulnerable source code and surrounding context into CSV and JSON reports. Useful for security audits, vulnerability triage, false positive analysis, and AI-assisted remediation.

## Features

- Export open alerts from a repository with automatic pagination.
- Retrieve source code at the scanned commit, not the latest branch revision.
- Include alert metadata, CWE tags (when available), file locations, highlighted line ranges, and configurable code context.
- Cache repeated source-file requests.
- No third-party Python dependencies.

## Prerequisites

- Python 3.8+
- A recent [GitHub CLI](https://cli.github.com/) version supporting `gh api --paginate --slurp`.
- Read access to code scanning alerts and repository contents.

## Usage

Clone or download this repository, then authenticate with GitHub:

```bash
gh auth login
gh auth refresh -s security_events
```

Run the exporter from the project directory:

```bash
python3 export_vulnerabilities.py OWNER/REPO
```

Optionally customize the context and output directory:

```bash
python3 export_vulnerabilities.py OWNER/REPO --context 50 --output-dir reports
```

For fine-grained personal access tokens, grant **Code scanning alerts: Read** and **Contents: Read** for the target repository. The CLI can also authenticate through the `GH_TOKEN` environment variable. Do not commit credentials.

## Output

| File | Description |
| --- | --- |
| `vulnerabilities.csv` | Excel-compatible report with alert metadata and source snippets |
| `vulnerabilities.json` | Structured report with original source text |

Each alert includes its ID, severity, rule, CWE tags, description, message, state, file, ref, commit SHA, line range, GitHub URL, and these fields:

- `vulnerable_code`: exact source lines reported by the scanner.
- `context_code`: surrounding source lines, with `>>` marking the reported range.
- `export_error`: explanation if the source cannot be retrieved.

By default, the exporter includes 20 context lines on each side. Both files are created even when no open alerts exist. Existing reports with the same names are overwritten. Exit codes: `0` for success, `1` for a failed export, and `2` for a completed export with one or more source retrieval errors.

## Limitations

- Exports open alerts from a single repository using the most recent instance returned by the alerts API; it does not enumerate every branch or instance.
- Does not extract full SARIF data flow paths or entire related functions.
- Source availability depends on permissions, the scanned commit, and API limitations.
- Reported source lines indicate scanner findings, not independently verified vulnerabilities.
- CSV text that resembles a spreadsheet formula is prefixed with an apostrophe as a precaution. JSON preserves the original text.

## Security

Reports may contain proprietary code, secrets, and vulnerability details. Keep them private and review them before sharing with external tools. Generated reports are excluded by `.gitignore`.

## Contributing

Issues, feature requests, and pull requests are welcome.
