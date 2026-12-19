#!/usr/bin/env python3
"""
program-intel.py — tarik policy, scope, dan bounty table langsung dari HackerOne,
lalu REKONSILIASI aturan keras (rate limit, kelas out-of-scope, non-URL asset) ke
`scope/active.yaml` supaya yang di-enforce = policy asli, bukan default.

Sumber data = GraphQL H1 (data resmi program), BUKAN scraping HTML.
Browser (Botasaurus) hanya fallback kalau GraphQL gagal / halaman butuh render JS.

Pemakaian:
    # 1. tarik intel + tulis file ringkasan
    python3 scripts/harness/program-intel.py <handle> [--out DIR]
    # 2. tarik intel DAN patch scope aktif (rate + policy_rules block + marker)
    python3 scripts/harness/program-intel.py <handle> --apply scope/active.yaml
    # 3. GATE (lokal, tanpa fetch): tolak kalau scope bug_bounty belum rekonsiliasi
    python3 scripts/harness/program-intel.py --gate scope/active.yaml
    # 4. re-parse dari policy tersimpan (offline / test)
    python3 scripts/harness/program-intel.py <handle> --policy-file recon/x/POLICY.md --apply scope/active.yaml

Output (mode fetch):
    <out>/POLICY.md          policy lengkap (markdown)
    <out>/SCOPE.tsv          asset_type, asset_identifier, eligible
    <out>/SCOPE_SUMMARY.txt  ringkasan + daftar kelas vuln in/out of scope
    <out>/META.json          metadata program

Exit code --gate: 0 = lolos, 2 = scope belum rekonsiliasi / rate stale.
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import date

GQL = 'https://hackerone.com/graphql'
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# UA ber-versi: H1 tolak UA tanpa versi Chrome/x ("Unsupported Browser").
_DEFAULT_UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
               '(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36')

# asset_type H1 yang BUKAN host web — gampang kelewat kalau cuma enumerasi host.
_NON_WEB_ASSET = {
    'GOOGLE_PLAY_APP_ID', 'APPLE_STORE_APP_ID', 'OTHER_IPA', 'TESTFLIGHT',
    'WINDOWS_APP_STORE_APP_ID', 'SOURCE_CODE', 'DOWNLOADABLE_EXECUTABLES',
    'HARDWARE', 'OTHER', 'AI_MODEL', 'SMART_CONTRACT',
}

QUERY = """
query ProgramIntel($handle: String!) {
  team(handle: $handle) {
    name
    handle
    offers_bounties
    submission_state
    triage_active
    allows_private_disclosure
    policy
    structured_scopes {
      edges {
        node {
          asset_identifier
          asset_type
          eligible_for_bounty
          eligible_for_submission
          instruction
        }
      }
    }
  }
}
"""


def resolve_ua(outdir=None):
    """Urutan: env BB_H1_UA -> <outdir>/ua_h1.txt -> scope/ua_h1.txt -> default ber-versi."""
    env = os.environ.get('BB_H1_UA')
    if env:
        return env.strip()
    cands = []
    if outdir:
        cands.append(os.path.join(outdir, 'ua_h1.txt'))
    cands.append(os.path.join(ROOT, 'scope', 'ua_h1.txt'))
    for c in cands:
        try:
            return open(c).read().strip()
        except OSError:
            continue
    return _DEFAULT_UA


def gql(handle, ua):
    payload = json.dumps({'query': QUERY, 'variables': {'handle': handle}}).encode()
    req = urllib.request.Request(GQL, data=payload, method='POST')
    req.add_header('Content-Type', 'application/json')
    req.add_header('User-Agent', ua)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = json.loads(r.read())
    except urllib.error.HTTPError as e:
        sys.exit(f'GraphQL HTTP {e.code}: {e.read()[:200]}')
    except Exception as e:
        sys.exit(f'GraphQL error: {e}')

    if 'errors' in body:
        sys.exit('GraphQL errors: ' + json.dumps(body['errors'])[:500])
    team = body.get('data', {}).get('team')
    if not team:
        sys.exit(f'Program "{handle}" tidak ditemukan / tidak publik')
    return team


def browser_fallback(url, ua):
    """Fallback: render pakai Botasaurus kalau GraphQL gagal."""
    try:
        from botasaurus.browser import browser, Driver
    except ImportError:
        print('  [!] Botasaurus tidak terpasang, fallback dilewati', file=sys.stderr)
        return None

    @browser(headless=True, block_images=True, user_agent=ua)
    def scrape(driver: Driver, url):
        driver.get(url)
        driver.wait_for_element('body', timeout=30)
        driver.sleep(3)
        return driver.page_source

    try:
        return scrape(url)
    except Exception as e:
        print(f'  [!] browser fallback gagal: {e}', file=sys.stderr)
        return None


def parse_rules(policy):
    """Ambil aturan keras dari teks policy (rate limit, list in/out of scope)."""
    out = {'rate_limit': None, 'forbidden': [], 'in_scope_classes': [], 'out_of_scope': []}

    # beberapa variasi frasa rate-limit di policy H1
    for pat in (r'not exceed\s+(\d+)\s+requests?\s+per\s+second',
                r'(?:max(?:imum)?|limit\w*)\s+(?:of\s+)?(\d+)\s+requests?\s+per\s+second',
                r'(\d+)\s+requests?\s+per\s+second'):
        m = re.search(pat, policy, re.I)
        if m:
            out['rate_limit'] = int(m.group(1))
            break

    def bullets_after(heading, stop_headings):
        pat = re.compile(rf'##\s*{heading}[^\n]*\n(.*?)(?=\n##\s|$)', re.S | re.I)
        mm = pat.search(policy)
        if not mm:
            return []
        block = mm.group(1)
        items = []
        for line in block.splitlines():
            line = line.strip()
            if line.startswith('- '):
                t = re.sub(r'[`*]', '', line[2:]).strip()
                if t:
                    items.append(t)
        return items

    # heading bervariasi antar platform (H1 "Out of Scope Vulnerabilities",
    # Bugcrowd/Intigriti "Out of Scope"/"Exclusions", dsb) — cocokkan longgar.
    out['in_scope_classes'] = bullets_after(
        r'(?:In[-\s]?Scope(?:\s+Vulnerabilities)?|Eligible\s+Vulnerabilities|'
        r'Accepted\s+Vulnerabilities)', None)
    out['out_of_scope'] = bullets_after(
        r'(?:Out[-\s]?of[-\s]?Scope(?:\s+Vulnerabilities)?|Exclusions?|'
        r'Ineligible(?:\s+Findings)?|Not\s+Eligible)', None)

    for line in policy.splitlines():
        if re.match(r'\s*-\s*(Do not|Avoid)', line, re.I):
            out['forbidden'].append(re.sub(r'^\s*-\s*', '', line).strip())
    return out


# ----------------------------------------------------------------------------
# Rekonsiliasi scope + gate
# ----------------------------------------------------------------------------
def _yaml_str(s):
    """Scalar YAML aman (kelas policy bisa mengandung ':' / '#')."""
    return json.dumps(s, ensure_ascii=False)


def _block_val(text, parent, child):
    """Ambil nilai child di bawah top-level key `parent` (mis. rules.max_rps)."""
    cur = None
    for ln in text.splitlines():
        m = re.match(r'^(\S[^:]*):', ln)
        if m:
            cur = m.group(1)
        mm = re.match(rf'^\s+{re.escape(child)}:\s*(.+?)\s*$', ln)
        if mm and cur == parent:
            return mm.group(1).strip().strip('"\'')
    return None


def reconcile_scope(scope_path, rules, non_url_assets, source):
    """Patch scope/active.yaml: max_rps dari policy + blok policy_rules + marker.
    Backup dulu (scope = data engagement). Idempotent (blok lama dibuang)."""
    scope_path = scope_path if os.path.isabs(scope_path) else os.path.join(ROOT, scope_path)
    if not os.path.exists(scope_path):
        sys.exit(f'--apply: scope {scope_path} tidak ada')
    import shutil
    import time
    bak = scope_path + '.bak-' + time.strftime('%Y%m%d-%H%M%S')
    shutil.copy2(scope_path, bak)

    lines = open(scope_path, encoding='utf-8').read().splitlines()

    # 1. update rules.max_rps kalau policy punya rate-limit
    changed_rate = None
    if rules.get('rate_limit'):
        in_rules = False
        for i, ln in enumerate(lines):
            if re.match(r'^rules:\s*$', ln):
                in_rules = True
                continue
            if re.match(r'^\S', ln):
                in_rules = False
            if in_rules:
                m = re.match(r'^(\s+)max_rps:\s*(\d+)', ln)
                if m:
                    old = int(m.group(2))
                    lines[i] = f'{m.group(1)}max_rps: {rules["rate_limit"]}   # policy {source} (reconciled)'
                    changed_rate = (old, rules['rate_limit'])

    # 2. buang blok policy_rules + marker policy_verified lama
    out, skip = [], False
    for ln in lines:
        if re.match(r'^policy_rules:\s*$', ln):
            skip = True
            continue
        if skip and re.match(r'^\S', ln):
            skip = False
        if skip:
            continue
        if re.match(r'^policy_verified:', ln):
            continue
        out.append(ln)
    lines = out
    while lines and not lines[-1].strip():
        lines.pop()

    # 3. tulis blok baru
    blk = ['', f'policy_verified: "{date.today().isoformat()}"', 'policy_rules:',
           f'  source: "{source}"']
    if rules.get('rate_limit'):
        blk.append(f'  max_rps: {rules["rate_limit"]}')
    if rules.get('out_of_scope'):
        blk.append('  out_of_scope_classes:')
        blk += [f'    - {_yaml_str(x)}' for x in rules['out_of_scope']]
    if rules.get('forbidden'):
        blk.append('  forbidden:')
        blk += [f'    - {_yaml_str(x)}' for x in rules['forbidden']]
    if non_url_assets:
        blk.append('  non_url_assets:   # asset non-web yang eligible — jangan lupa diuji')
        blk += [f'    - {_yaml_str(x)}' for x in non_url_assets]

    open(scope_path, 'w', encoding='utf-8').write('\n'.join(lines + blk) + '\n')
    print(f'[apply] scope di-reconcile -> {scope_path}')
    print(f'        backup: {bak}')
    if changed_rate:
        print(f'        max_rps: {changed_rate[0]} -> {changed_rate[1]} (dari policy)')
    elif rules.get('rate_limit'):
        print(f'        policy rate-limit: {rules["rate_limit"]} rps (set di policy_rules; '
              f'tak ada rules.max_rps untuk di-update)')
    else:
        print('        [!] policy tak menyebut rate-limit eksplisit — cek POLICY.md manual')
    if rules.get('out_of_scope'):
        print(f'        {len(rules["out_of_scope"])} kelas out-of-scope dicatat')
    if non_url_assets:
        print(f'        {len(non_url_assets)} non-URL asset dicatat: {", ".join(non_url_assets[:3])}'
              + (' ...' if len(non_url_assets) > 3 else ''))


def run_gate(scope_path):
    """Gate lokal (tanpa fetch). Tolak kalau scope bug_bounty/vdp belum rekonsiliasi
    policy, atau rules.max_rps lebih longgar dari policy_rules.max_rps."""
    scope_path = scope_path if os.path.isabs(scope_path) else os.path.join(ROOT, scope_path)
    if not os.path.exists(scope_path):
        print(f'[gate] DENY: scope {scope_path} tidak ada', file=sys.stderr)
        return 2
    text = open(scope_path, encoding='utf-8').read()

    def top(key):
        m = re.search(rf'^{key}:\s*(.+?)\s*$', text, re.M)
        return m.group(1).strip().strip('"\'') if m else None

    if not re.search(r'^authorized:\s*(true|yes)\b', text, re.M | re.I):
        print('[gate] scope tidak authorized — guard yang urus, gate lewat')
        return 0

    ptype = (top('program_type') or '').lower()
    # Fail-closed: client_pentest/internal diatur SoW (gate lewat). Selain itu —
    # bug_bounty, vdp, ATAU program_type kosong/unknown — WAJIB rekonsiliasi policy.
    if ptype in ('client_pentest', 'internal'):
        print(f'[gate] OK — program_type={ptype}: policy platform tidak berlaku '
              '(SoW/operator yang mengatur)')
        return 0

    pv = top('policy_verified')
    if pv is None or pv.lower() in ('false', 'no', ''):
        rel = os.path.relpath(scope_path, ROOT)
        print(f'[gate] DENY: scope "{ptype or "unknown"}" tapi policy BELUM direkonsiliasi.', file=sys.stderr)
        print(f'       HackerOne  : python3 scripts/harness/program-intel.py <handle> --apply {rel}', file=sys.stderr)
        print('       Platform lain (Bugcrowd/Intigriti/YWH/VDP): simpan teks brief/policy, lalu', file=sys.stderr)
        print(f'                    program-intel.py <nama> --policy-file brief.md --source bugcrowd:<nama> --apply {rel}', file=sys.stderr)
        print('       Tanpa policy platform: set manual `policy_verified: n/a` (operator tanggung risiko).', file=sys.stderr)
        return 2

    rules_rps = _block_val(text, 'rules', 'max_rps')
    pol_rps = _block_val(text, 'policy_rules', 'max_rps')
    if rules_rps and pol_rps and rules_rps.isdigit() and pol_rps.isdigit():
        if int(rules_rps) > int(pol_rps):
            print(f'[gate] DENY: rules.max_rps={rules_rps} > policy {pol_rps} rps. '
                  'Turunkan rules.max_rps ke <= policy.', file=sys.stderr)
            return 2

    print(f'[gate] OK — policy terverifikasi ({pv}), rate patuh policy'
          + (f' ({pol_rps} rps)' if pol_rps else ''))
    return 0


def non_url_assets_from_rows(rows):
    """rows = (asset_type, asset_identifier, elig_bounty, elig_submission)."""
    out = []
    for t, ident, _b, subm in rows:
        if t in _NON_WEB_ASSET and subm.lower() == 'true':
            out.append(f'{t}:{ident}')
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('handle', nargs='?', help='handle program H1 (tak perlu untuk --gate)')
    ap.add_argument('--out', default=None)
    ap.add_argument('--apply', metavar='SCOPE',
                    help='patch rate + policy_rules + marker ke scope (mis. scope/active.yaml)')
    ap.add_argument('--gate', metavar='SCOPE',
                    help='GATE lokal: exit 2 kalau scope bug_bounty belum rekonsiliasi (tanpa fetch)')
    ap.add_argument('--policy-file', metavar='PATH',
                    help='baca policy dari file (offline / platform non-H1), bukan GraphQL')
    ap.add_argument('--source', metavar='LABEL',
                    help='label sumber utk policy_rules.source (mis. bugcrowd:acme, intigriti:x); '
                         'default hackerone:<handle> atau policyfile:<handle>')
    ap.add_argument('--browser-fallback', action='store_true',
                    help='render halaman policy pakai Botasaurus kalau policy GraphQL kosong')
    args = ap.parse_args()

    # mode gate: murni lokal, tak ada fetch
    if args.gate:
        return run_gate(args.gate)

    if not args.handle:
        ap.error('handle wajib (kecuali --gate)')

    outdir = args.out or f'recon/{args.handle.replace("-", "_")}'
    if not os.path.isabs(outdir):
        outdir = os.path.join(ROOT, outdir)
    os.makedirs(outdir, exist_ok=True)
    ua = resolve_ua(outdir)

    rows = []
    if args.policy_file:
        print(f'[*] policy dari file: {args.policy_file}')
        policy = open(args.policy_file, encoding='utf-8').read()
        meta = {'name': args.handle, 'handle': args.handle}
    else:
        print(f'[*] Ambil program intel: {args.handle}')
        team = gql(args.handle, ua)
        policy = team.get('policy') or ''
        if not policy and args.browser_fallback:
            print('[*] policy kosong -> fallback browser')
            html = browser_fallback(f'https://hackerone.com/{args.handle}', ua)
            if html:
                policy = re.sub(r'<[^>]+>', '\n', html)

        meta = {k: team.get(k) for k in
                ('name', 'handle', 'offers_bounties', 'submission_state',
                 'triage_active', 'allows_private_disclosure')}
        json.dump(meta, open(os.path.join(outdir, 'META.json'), 'w'), indent=2)

        edges = (team.get('structured_scopes') or {}).get('edges') or []
        for e in edges:
            n = e['node']
            rows.append((n.get('asset_type', ''), n.get('asset_identifier', ''),
                         str(n.get('eligible_for_bounty')), str(n.get('eligible_for_submission'))))
        with open(os.path.join(outdir, 'SCOPE.tsv'), 'w') as f:
            f.write('asset_type\tasset_identifier\teligible_for_bounty\teligible_for_submission\n')
            for r in rows:
                f.write('\t'.join(r) + '\n')
        print(f'  scope       : {len(rows)} asset -> {outdir}/SCOPE.tsv')

    open(os.path.join(outdir, 'POLICY.md'), 'w').write(policy)
    print(f'  policy      : {len(policy)} char -> {outdir}/POLICY.md')

    rules = parse_rules(policy)
    non_url = non_url_assets_from_rows(rows)

    lines = [f'# {meta.get("name") or args.handle}', '']
    lines.append(f'offers_bounties   : {meta.get("offers_bounties")}')
    lines.append(f'submission_state  : {meta.get("submission_state")}')
    lines.append(f'assets total      : {len(rows)}')
    elig = sum(1 for r in rows if r[2].lower() == 'true')
    lines.append(f'eligible_for_bounty: {elig}')
    if non_url:
        lines.append(f'NON-URL assets    : {len(non_url)} -> {", ".join(non_url)}')
    lines.append('')
    if rules['rate_limit']:
        lines.append(f'## RATE LIMIT (WAJIB): max {rules["rate_limit"]} request/detik')
        lines.append('')
    if rules['forbidden']:
        lines.append('## LARANGAN (Rules of Engagement)')
        lines += [f'- {x}' for x in rules['forbidden']]
        lines.append('')
    if rules['in_scope_classes']:
        lines.append('## KELAS VULN IN-SCOPE')
        lines += [f'- {x}' for x in rules['in_scope_classes']]
        lines.append('')
    if rules['out_of_scope']:
        lines.append('## KELAS VULN OUT OF SCOPE')
        lines += [f'- {x}' for x in rules['out_of_scope']]
        lines.append('')
    summary = '\n'.join(lines)
    open(os.path.join(outdir, 'SCOPE_SUMMARY.txt'), 'w').write(summary)
    print(f'  summary     : {outdir}/SCOPE_SUMMARY.txt')
    print()
    print(summary)

    if args.apply:
        if args.source:
            source_label = args.source
        elif args.policy_file:
            source_label = f'policyfile:{args.handle}'
        else:
            source_label = f'hackerone:{meta.get("handle") or args.handle}'
        print()
        reconcile_scope(args.apply, rules, non_url, source_label)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
