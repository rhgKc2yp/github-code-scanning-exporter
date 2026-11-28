#!/usr/bin/env python3
"""Export GitHub code scanning alerts and source context."""

import argparse
import csv
import json
import re
import subprocess
import sys
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

CONTEXT_LINES = 20
FIELDS = (
    'repository', 'alert_id', 'severity', 'rule_id', 'description', 'cwe',
    'state', 'message', 'file', 'branch', 'commit_sha', 'start_line',
    'end_line', 'vulnerable_code', 'context_code', 'url', 'export_error',
)


def gh_api(endpoint, *args):
    """Use the currently authenticated GitHub CLI session."""
    try:
        return subprocess.check_output(
            ['gh', 'api', endpoint, *args],
            stderr=subprocess.PIPE, encoding='utf-8', errors='replace',
        )
    except FileNotFoundError as exc:
        raise RuntimeError('GitHub CLI (gh) is not installed or not on PATH.') from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError((exc.stderr or str(exc)).strip()) from exc


@lru_cache(maxsize=256)
def get_source(repo, path, sha):
    endpoint = f'repos/{repo}/contents/{quote(path, safe="/")}?ref={quote(sha, safe="")}'
    return gh_api(endpoint, '-H', 'Accept: application/vnd.github.raw+json').splitlines()


def fetch_alerts(repo):
    pages = json.loads(gh_api(
        f'repos/{repo}/code-scanning/alerts?state=open&per_page=100',
        '--paginate', '--slurp',
    ))
    return [alert for page in pages for alert in page]


def export_alert(repo, alert, context_lines):
    rule = alert.get('rule') or {}
    instance = alert.get('most_recent_instance') or {}
    location = instance.get('location') or {}
    path = location.get('path')
    sha = instance.get('commit_sha')
    start = location.get('start_line') or 0
    end = location.get('end_line') or start
    vulnerable_code = context_code = error = ''

    try:
        if not path or not sha or not start:
            raise ValueError('Missing source location or commit SHA')
        lines = get_source(repo, path, sha)
        if not 1 <= start <= end <= len(lines):
            raise ValueError('Invalid source line range')
        first = max(1, start - context_lines)
        last = min(len(lines), end + context_lines)
        vulnerable_code = '\n'.join(lines[start - 1:end])
        context_code = '\n'.join(
            f"{'>>' if start <= i <= end else '  '} {i:5d} | {lines[i - 1]}"
            for i in range(first, last + 1)
        )
    except (RuntimeError, ValueError) as exc:
        error = str(exc)

    return {
        'repository': repo,
        'alert_id': alert['number'],
        'severity': rule.get('security_severity_level') or rule.get('severity'),
        'rule_id': rule.get('id'),
        'description': rule.get('description'),
        'cwe': ', '.join(tag for tag in (rule.get('tags') or []) if 'cwe-' in tag.lower()),
        'state': alert.get('state'),
        'message': (instance.get('message') or {}).get('text'),
        'file': path,
        'branch': instance.get('ref'),
        'commit_sha': sha,
        'start_line': start,
        'end_line': end,
        'vulnerable_code': vulnerable_code,
        'context_code': context_code,
        'url': alert.get('html_url'),
        'export_error': error,
    }


def csv_safe(value):
    # Mitigate spreadsheet formula injection. JSON retains the original text.
    if isinstance(value, str) and (
        value.lstrip().startswith(('=', '+', '-', '@'))
        or value.startswith(('\t', '\r', '\n'))
    ):
        return "'" + value
    return value


def write_reports(results, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / 'vulnerabilities.json').open('w', encoding='utf-8') as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
        f.write('\n')
    with (output_dir / 'vulnerabilities.csv').open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        for row in results:
            writer.writerow({k: csv_safe(v) for k, v in row.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repository', metavar='OWNER/REPO', help='GitHub repository')
    parser.add_argument('--context', type=int, default=CONTEXT_LINES,
                        help='Lines before and after the alert (default: %(default)s)')
    parser.add_argument('--output-dir', type=Path, default=Path('.'),
                        help='Directory for CSV and JSON reports (default: current directory)')
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', args.repository):
        parser.error('repository must be in OWNER/REPO format')
    if args.context < 0:
        parser.error('--context must be non-negative')

    try:
        alerts = fetch_alerts(args.repository)
        results = []
        for alert in alerts:
            row = export_alert(args.repository, alert, args.context)
            results.append(row)
            print(f"Processed alert #{row['alert_id']}" + (' (source unavailable)' if row['export_error'] else ''))
        write_reports(results, args.output_dir)
    except (RuntimeError, OSError, ValueError) as exc:
        print(f'Export failed: {exc}', file=sys.stderr)
        return 1

    failures = sum(bool(row['export_error']) for row in results)
    print(f'Exported {len(results)} alert(s) to {args.output_dir.resolve()}')
    if failures:
        print(f'Warning: {failures} alert(s) have source retrieval errors; see export_error.', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
