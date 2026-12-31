// scripts.js: scripts shown in a lesson (code: 'name'). Each text equals its file in tools/, checked by test.js.
const SCRIPTS = {
  'appid_diff.py': String.raw`#!/usr/bin/env python3
"""Compare two monthly App-ID CSV exports. It does not change them and never connects to a firewall.

  python3 appid_diff.py november.csv december.csv --group APPROVED-APPS
  python3 appid_diff.py november.csv december.csv --group APPROVED-APPS --only category=business-systems
"""
import argparse, csv, io, re, sys
from pathlib import Path

NAMES = ('name', 'application', 'application name', 'app', 'app name', 'app-id', 'appid', 'app id')
SAFE = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]*')


def key(s):
    return re.sub(r'[\s_]+', ' ', (s or '').strip().lower())


def load(path, column):
    try:
        raw = Path(path).read_bytes()
    except OSError as e:
        sys.exit(f'Cannot read {path}: {e.strerror}')
    enc = 'utf-16' if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8-sig'
    try:
        text = raw.decode(enc)
    except UnicodeDecodeError:
        text = raw.decode('cp1252', errors='replace')
    want = (key(column),) if column else NAMES
    for sep in ',;\t':                                      # find the header line, whatever the separator
        rows = [r for r in csv.reader(io.StringIO(text, newline=''), delimiter=sep) if any(c.strip() for c in r)]
        for i, r in enumerate(rows[:20]):                   # a report may have title lines above the header
            head = [key(c) for c in r]
            hit = next((head.index(w) for w in want if w in head), None)
            if hit is not None:
                break
        else:
            continue
        break
    else:
        sys.exit(f'{path}: no column with the application name. Use --column. The file starts with: {text[:200]!r}')
    apps = {}
    for r in rows[i + 1:]:
        name = r[hit].strip() if hit < len(r) else ''
        if name:
            apps.setdefault(name.lower(), {**{h: c.strip() for h, c in zip(head, r)}, '_name': name})
    if not apps:
        sys.exit(f'{path}: the header was found, but no applications below it')
    return apps


def main():
    p = argparse.ArgumentParser(description='Compare two monthly App-ID CSV exports.')
    p.add_argument('old'); p.add_argument('new')
    p.add_argument('--group', help='application group for the draft commands')
    p.add_argument('--device-group', help='Panorama device group that holds the application group')
    p.add_argument('--only', action='append', default=[], metavar='COLUMN=TEXT', help='keep new apps where this column contains the text (repeat to narrow)')
    p.add_argument('--column', help='name of the column with the application name')
    p.add_argument('--out', default='new-app-ids.csv', help='CSV with the new and changed apps')
    a = p.parse_args()
    sys.stdout.reconfigure(errors='replace')                 # old Windows consoles cannot show every character

    if Path(a.out).resolve() in (Path(a.old).resolve(), Path(a.new).resolve()):
        sys.exit('--out would overwrite one of your reports')
    old, new = load(a.old, a.column), load(a.new, a.column)
    both = set.intersection(*(set().union(*(x.keys() for x in s.values())) for s in (old, new))) - {'_name'}
    added = [new[k] for k in sorted(new.keys() - old.keys())]
    removed = [old[k]['_name'] for k in sorted(old.keys() - new.keys())]
    changed = [(new[k], [c for c in sorted(both) if old[k].get(c, '').lower() != new[k].get(c, '').lower()]) for k in sorted(new.keys() & old.keys())]
    changed = [(r, c) for r, c in changed if c]
    chosen = added
    for rule in a.only:
        col, sep, text = rule.partition('=')
        if not sep or not any(key(col) in r for r in new.values()):
            sys.exit(f'--only {rule}: use COLUMN=TEXT. Columns: ' + ', '.join(sorted(both)))
        chosen = [r for r in chosen if text.lower() in r.get(key(col), '').lower()]

    print(f'{len(old)} apps before, {len(new)} now: {len(added)} new, {len(removed)} removed, {len(changed)} changed')
    if len(removed) > max(20, len(old) // 10):
        print('WARNING: many apps are missing from the newer file. Were both exports made in the same way?')
    print('\nNEW'); [print('  ' + ('* ' if r in chosen else '  ') + r['_name']) for r in added]
    print('\nREMOVED OR RENAMED'); [print('    ' + n) for n in removed]
    print('\nCHANGED'); [print(f"    {r['_name']}: {', '.join(c)}") for r, c in changed]

    cols = [c for c in dict.fromkeys(c for r in new.values() for c in r) if c != '_name']
    with open(a.out, 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f); w.writerow(['status', 'changed columns', *cols])
        for r in added: w.writerow(['new', '', *(r.get(c, '') for c in cols)])
        for r, c in changed: w.writerow(['changed', ', '.join(c), *(r.get(x, '') for x in cols)])
    print(f'\nDetails: {a.out}')
    if a.group:
        for n in filter(None, (a.group, a.device_group)):
            if not SAFE.fullmatch(n): sys.exit(f'Unexpected characters in the name {n!r}')
        base = f'set device-group "{a.device_group}" ' if a.device_group else 'set '
        print('\nDRAFT COMMANDS (apps marked *). Delete the lines you do not want, then paste in configure mode:')
        for r in chosen:
            print(f'  {base}application-group "{a.group}" members {r["_name"]}' if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', r['_name']) else f'  # skipped, unusual name: {r["_name"]!r}')


if __name__ == '__main__':
    main()
`
};
if (typeof module !== 'undefined') globalThis.SCRIPTS = SCRIPTS;
