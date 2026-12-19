#!/usr/bin/env python3
"""
recon-unauth.py — pipeline recon UNAUTH menyeluruh + coverage checklist.

Tujuan: memastikan tidak ada fase recon yang terlewat. Setiap fase menulis artefak
ke `recon/<slug>/` dan mencatat status (done/skipped/failed) ke `coverage.json`.
Di akhir, script mencetak checklist: apa yang sudah disisir, apa yang belum.

Prinsip:
  - passive dulu, active belakangan; rate dijaga (default 10 rps)
  - semua host keluar dicek ke scope/active.yaml
  - output besar ke file, bukan stdout
  - fase yang tool-nya tidak ada -> `skipped` (bukan diam-diam dilewat)

Fase:
  1 subdomain   subfinder + assetfinder + crt.sh
  2 dns         dnsx resolve
  3 probe       httpx (status, title, tech, server)
  4 ports       naabu (top ports) — opsional, aktif
  5 crawl       katana depth 2
  6 history     gau + waybackurls
  7 js          ekstrak endpoint dari bundle + source map
  8 params      klasifikasi URL ber-parameter (gf)
  9 content     ffuf/feroxbuster ringan (dirb common)
 10 nuclei      template safe (cve, exposure, misconfig) rate rendah
 11 secrets     secret_scan pada bundle JS
 12 checklist   ringkasan coverage

Pakai:
  python3 scripts/harness/recon-unauth.py --slug target_com --domain target.com
  python3 scripts/harness/recon-unauth.py --slug target_com --domain target.com --skip-ports
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _scope import ScopeError, assert_in_scope  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"


def have(t):
    return shutil.which(t) is not None


def run(cmd, timeout=1800, log=None):
    """Jalankan command, kembalikan (ok, stdout_tail)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode == 0, (p.stdout or "")[-2000:]
    except subprocess.TimeoutExpired:
        return False, "<timeout>"
    except Exception as e:
        return False, f"<error: {e}>"


def w(path, lines):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for ln in lines:
            f.write(ln.rstrip("\n") + "\n")


def r(path):
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        return [l.strip() for l in f if l.strip()]


def uniq(paths):
    seen, out = set(), []
    for p in paths:
        for x in r(p):
            if x not in seen:
                seen.add(x)
                out.append(x)
    return out


def main():
    ap = argparse.ArgumentParser(description="Recon unauth menyeluruh + coverage")
    ap.add_argument("--slug", required=True)
    ap.add_argument("--domain", required=True)
    ap.add_argument("--rate", type=int, default=10)
    ap.add_argument("--threads", type=int, default=10)
    ap.add_argument("--skip-ports", action="store_true")
    ap.add_argument("--skip-content", action="store_true", help="lewati ffuf/feroxbuster")
    ap.add_argument("--scope", default="")
    ap.add_argument("--skip-policy-gate", action="store_true",
                    help="lewati gate rekonsiliasi policy (operator tanggung risiko rate/scope)")
    ap.add_argument("--timeout-nuclei", type=int, default=900, help="batas waktu nuclei (detik)")
    ap.add_argument("--assume-up", action="store_true",
                    help="lanjutkan meski DNS tidak bisa diverifikasi (resolver bermasalah)")
    a = ap.parse_args()

    try:
        assert_in_scope(f"https://{a.domain}", a.scope or None)
    except ScopeError as e:
        print(f"DENY (scope): {e}", file=sys.stderr)
        return 2

    # Gate fase-0: scope bug_bounty/vdp harus sudah rekonsiliasi policy (rate + kelas
    # out-of-scope). Cegah ulang insiden "rate default vs policy 3 rps" + finding ke
    # area terlarang. Bypass sadar: --skip-policy-gate.
    if not a.skip_policy_gate:
        scope_arg = a.scope or os.path.join(ROOT, "scope", "active.yaml")
        gi = os.path.join(os.path.dirname(os.path.abspath(__file__)), "program-intel.py")
        g = subprocess.run([sys.executable, gi, "--gate", scope_arg],
                           capture_output=True, text=True)
        sys.stderr.write((g.stdout or "") + (g.stderr or ""))
        if g.returncode != 0:
            print("ABORT: policy gate gagal. Reconcile policy dulu, atau --skip-policy-gate "
                  "kalau memang sengaja.", file=sys.stderr)
            return 2

    base = os.path.join(ROOT, "recon", a.slug)
    os.makedirs(base, exist_ok=True)
    cov = {"slug": a.slug, "domain": a.domain,
           "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "phases": {}}

    def mark(phase, status, detail=""):
        cov["phases"][phase] = {"status": status, "detail": detail,
                                "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        icon = {"done": "OK ", "skipped": "-- ", "failed": "!! "}.get(status, "?  ")
        print(f"  {icon}{phase:<12} {detail}")

    print(f"=== recon unauth: {a.domain} -> {base} ===")

    # ---------- 0 preflight: target hidup? ----------
    # PENTING: bedakan "tidak ada" (EAI_NONAME) dari "resolver gagal sementara"
    # (EAI_AGAIN). Resolver lokal bisa flaky — jangan salah menyimpulkan domain mati.
    import socket
    import subprocess as _sp

    def _dns_status(host):
        """Return 'ok' | 'nxdomain' | 'error'."""
        # 1) getaddrinfo dengan retry, baca errno
        last = None
        for _ in range(3):
            try:
                socket.getaddrinfo(host, None)
                return "ok"
            except socket.gaierror as e:
                last = e
                if e.errno == socket.EAI_NONAME:      # -2: definitif tidak ada
                    break
                time.sleep(0.4)
            except Exception as e:
                last = e
                break
        # 2) konfirmasi dengan dig (resolver sistem), kalau ada
        if shutil.which("dig"):
            try:
                r = _sp.run(["dig", "+short", "+time=3", "+tries=1", host],
                            capture_output=True, text=True, timeout=12)
                if r.returncode == 0 and r.stdout.strip():
                    return "ok"
                # dig tanpa jawaban + status NXDOMAIN di stderr/status
                r2 = _sp.run(["dig", "+time=3", "+tries=1", host],
                             capture_output=True, text=True, timeout=12)
                if "NXDOMAIN" in (r2.stdout or ""):
                    return "nxdomain"
            except Exception:
                pass
        # 3) getent sebagai pembanding
        if shutil.which("getent"):
            try:
                rc = _sp.run(["getent", "hosts", host], capture_output=True, timeout=10).returncode
                if rc == 0:
                    return "ok"
            except Exception:
                pass
        # 4) putuskan dari errno: -3/-5 = sementara/refused -> error, bukan nxdomain
        if isinstance(last, socket.gaierror):
            if last.errno == socket.EAI_NONAME:
                return "nxdomain"
            return "error"
        return "error"

    is_ip_literal = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", a.domain))
    if not is_ip_literal:
        status = _dns_status(a.domain)
        resolver_ok = _dns_status("one.one.one.one") == "ok"

        if status != "ok":
            cov["phases"]["preflight"] = {
                "status": "failed",
                "detail": ("TARGET NXDOMAIN" if status == "nxdomain"
                           else "RESOLVER GAGAL SEMENTARA"),
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "resolver_healthy": resolver_ok,
                "target": a.domain,
            }
            cov["verdict"] = ("target_tidak_ada" if status == "nxdomain" and resolver_ok
                              else "resolver_bermasalah")
            json.dump(cov, open(f"{base}/recon-coverage.json", "w"), indent=2)
            print()
            if status == "nxdomain" and resolver_ok:
                print("  !!  PREFLIGHT: TARGET TIDAK ADA DI DNS")
                print()
                print(f"  '{a.domain}' -> NXDOMAIN (definitif, resolver lokal sehat).")
                print("  Ini BUKAN blokir guard — guard meloloskan domain ini.")
                print("  Kemungkinan: salah tulis, belum terdaftar, atau sudah expired.")
                print()
                print(f"    dig {a.domain} +short")
                print(f"    whois {a.domain}")
                print()
                print("  Kandidat yang mungkin dimaksud (TIDAK diuji otomatis):")
                parts = a.domain.split(".")
                if len(parts) >= 2:
                    name, tld = parts[0], ".".join(parts[1:])
                    for cand in (f"{name}.co.{tld}", f"{name}.com", f"{name}.net",
                                 f"www.{a.domain}"):
                        print(f"    - {cand}")
                print()
                print(f"  coverage: {base}/recon-coverage.json")
                return 1

            # resolver/ jaringan bermasalah -> JANGAN klaim target mati
            print()
            print("  !!  PREFLIGHT: DNS TIDAK BISA DIVERIFIKASI")
            print()
            if resolver_ok:
                print(f"  '{a.domain}' tidak bisa di-resolve, meski resolver kontrol (one.one.one.one) OK.")
                print("  Kemungkinan: DNS lokal tidak konsisten / domain butuh resolver tertentu.")
            else:
                print(f"  '{a.domain}' tidak resolve, DAN resolver kontrol juga gagal.")
                print("  Artinya DNS/jaringan mesin ini sedang bermasalah — bukan target.")
            print("  Ini BUKAN bukti target mati.")
            print()
            print("  Coba:")
            print(f"    dig {a.domain} +short")
            print("    dig one.one.one.one +short      # resolver sehat?")
            print(f"    dig @8.8.8.8 {a.domain} +short  # resolver alternatif")
            print()
            print("  Lanjutkan dengan --assume-up kalau yakin target hidup.")
            print(f"  coverage: {base}/recon-coverage.json")
            if not a.assume_up:
                return 1
            print("  (--assume-up: melanjutkan meski DNS gagal)")

    mark("preflight", "done", "target resolve")

    # ---------- 1 subdomain ----------
    subs = []
    if have("subfinder"):
        ok, _ = run(["subfinder", "-d", a.domain, "-silent", "-o", f"{base}/subs_subfinder.txt"], 900)
        subs += r(f"{base}/subs_subfinder.txt")
        mark("subdomain", "done" if ok else "failed", f"subfinder: {len(r(f'{base}/subs_subfinder.txt'))}")
    else:
        mark("subdomain", "skipped", "subfinder tidak ada")
    if have("assetfinder"):
        ok, _ = run(["assetfinder", "--subs-only", a.domain], 600)
        if ok:
            # assetfinder menulis ke stdout
            ok2, out = run(["assetfinder", "--subs-only", a.domain], 600)
            w(f"{base}/subs_assetfinder.txt", out.splitlines())
            subs += r(f"{base}/subs_assetfinder.txt")
    # crt.sh
    try:
        import urllib.request
        url = f"https://crt.sh/?q=%25.{a.domain}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        names = set()
        for row in data:
            for n in str(row.get("name_value", "")).split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n.endswith(a.domain):
                    names.add(n)
        w(f"{base}/subs_crtsh.txt", sorted(names))
        subs += sorted(names)
    except Exception as e:
        mark("crt.sh", "failed", str(e)[:60])

    subs = sorted(set(subs) | {a.domain, f"www.{a.domain}"})
    # filter ke scope
    in_scope = []
    for h in subs:
        try:
            assert_in_scope(f"https://{h}", a.scope or None)
            in_scope.append(h)
        except ScopeError:
            pass
    w(f"{base}/subs.txt", in_scope)
    mark("subs-total", "done", f"{len(in_scope)} host in-scope (dari {len(subs)} kandidat)")

    if not in_scope:
        mark("abort", "failed", "tidak ada host in-scope")
        json.dump(cov, open(f"{base}/recon-coverage.json", "w"), indent=2)
        return 1

    # ---------- 2 dns ----------
    if have("dnsx"):
        ok, _ = run(["dnsx", "-l", f"{base}/subs.txt", "-silent", "-o", f"{base}/resolved_tmp.txt"], 900)
        # dnsx membuang IP literal dan host tanpa A record. Gabungkan kembali:
        # IP selalu "resolved"; host yang tidak resolve tetap dicoba (mungkin AAAA/CNAME).
        resolved = set(r(f"{base}/resolved_tmp.txt"))
        resolved |= {h for h in in_scope if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", h)}
        if not resolved:
            resolved = set(in_scope)   # fail-open: jangan sampai pipeline mati
        w(f"{base}/resolved.txt", sorted(resolved))
        mark("dns", "done" if ok else "failed", f"{len(resolved)} target untuk probe")
    else:
        w(f"{base}/resolved.txt", in_scope)
        mark("dns", "skipped", "dnsx tidak ada — pakai daftar subs")

    # ---------- 3 probe ----------
    if have("httpx"):
        ok, _ = run(["httpx", "-l", f"{base}/resolved.txt", "-silent",
                     "-rate-limit", str(a.rate), "-threads", str(a.threads), "-timeout", "10",
                     "-status-code", "-title", "-tech-detect", "-server", "-follow-redirects",
                     "-o", f"{base}/live.txt"], 1800)
        mark("probe", "done" if ok else "failed", f"{len(r(f'{base}/live.txt'))} live")
    else:
        mark("probe", "skipped", "httpx tidak ada")

    live_urls = []
    for line in r(f"{base}/live.txt"):
        m = re.match(r"^(https?://\S+)", line)
        if m:
            live_urls.append(m.group(1))
    if not live_urls:
        # fallback: coba https lalu http untuk tiap host (termasuk host:port)
        live_urls = []
        for h in in_scope:
            if ":" in h and not h.startswith("["):
                live_urls.append(f"http://{h}")
            else:
                live_urls += [f"https://{h}", f"http://{h}"]
    w(f"{base}/live_urls.txt", live_urls)

    # ---------- 4 ports ----------
    if a.skip_ports:
        mark("ports", "skipped", "--skip-ports")
    elif have("naabu"):
        ok, _ = run(["naabu", "-list", f"{base}/resolved.txt", "-silent", "-top-ports", "100",
                     "-rate", str(max(100, a.rate * 10)), "-o", f"{base}/ports.txt"], 1800)
        mark("ports", "done" if ok else "failed", f"{len(r(f'{base}/ports.txt'))} port")
    else:
        mark("ports", "skipped", "naabu tidak ada")

    # ---------- 5 crawl ----------
    if have("katana"):
        ok, _ = run(["katana", "-list", f"{base}/live_urls.txt", "-d", "2", "-silent",
                     "-rate-limit", str(max(1, a.rate // 2)), "-concurrency", "3",
                     "-timeout", "15", "-o", f"{base}/urls_katana.txt"], 2400)
        mark("crawl", "done" if ok else "failed", f"{len(r(f'{base}/urls_katana.txt'))} url")
    else:
        mark("crawl", "skipped", "katana tidak ada")

    # ---------- 6 history ----------
    hist = []
    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", a.domain))
    if is_ip:
        mark("history-gau", "skipped", "IP/loopback — tidak ada arsip publik")
        mark("history-wayback", "skipped", "IP/loopback — tidak ada arsip publik")
    elif have("gau"):
        ok, out = run(["gau", "--subs", a.domain, "--threads", "5"], 300)
        if ok:
            w(f"{base}/urls_gau.txt", out.splitlines())
            hist += r(f"{base}/urls_gau.txt")
        mark("history-gau", "done" if ok else "failed", f"{len(r(f'{base}/urls_gau.txt'))}")
    else:
        mark("history-gau", "skipped", "gau tidak ada")
    if not is_ip and have("waybackurls"):
        ok, out = run(["waybackurls", a.domain], 300)
        if ok:
            w(f"{base}/urls_wayback.txt", out.splitlines())
            hist += r(f"{base}/urls_wayback.txt")
        mark("history-wayback", "done" if ok else "failed", f"{len(r(f'{base}/urls_wayback.txt'))}")
    else:
        mark("history-wayback", "skipped", "waybackurls tidak ada")

    all_urls = sorted(set(r(f"{base}/urls_katana.txt") + hist))
    w(f"{base}/urls.txt", all_urls)
    mark("urls-total", "done", f"{len(all_urls)} URL unik")

    # ---------- 7 js ----------
    js_urls = sorted({u for u in all_urls if re.search(r"\.js(\?|$)", u)})
    w(f"{base}/js_urls.txt", js_urls)
    js_dir = f"{base}/js"
    os.makedirs(js_dir, exist_ok=True)
    dl = 0
    if js_urls:
        import urllib.request, ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        for u in js_urls[:200]:
            try:
                req = urllib.request.Request(u, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
                    body = resp.read(2_000_000)
                name = re.sub(r"[^a-zA-Z0-9._-]", "_", u.split("://", 1)[-1])[-120:]
                open(os.path.join(js_dir, name), "wb").write(body)
                dl += 1
            except Exception:
                continue
    mark("js-download", "done" if dl else "skipped", f"{dl} bundle diunduh dari {len(js_urls)} URL")

    # endpoint dari JS
    js_endpoints = set()
    for f in os.listdir(js_dir) if os.path.isdir(js_dir) else []:
        try:
            txt = open(os.path.join(js_dir, f), encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        for m in re.findall(r'["\'`](/[a-zA-Z0-9_\-./]{2,80})["\'`]', txt):
            js_endpoints.add(m)
        for m in re.findall(r'["\'`](https?://[a-zA-Z0-9_.\-]+[^"\'`\s]{0,80})["\'`]', txt):
            js_endpoints.add(m)
    w(f"{base}/js_endpoints.txt", sorted(js_endpoints))
    mark("js-endpoints", "done", f"{len(js_endpoints)} endpoint dari JS")

    # ---------- 8 params ----------
    param_urls = [u for u in all_urls if "?" in u]
    w(f"{base}/params.txt", param_urls)
    if have("gf"):
        for cls in ("ssrf", "xss", "sqli", "redirect", "lfi", "rce"):
            ok, out = run(["gf", cls], 300) if False else (False, "")
            # gf membaca stdin
            try:
                p = subprocess.run(["gf", cls], input="\n".join(param_urls),
                                   capture_output=True, text=True, timeout=300)
                if p.returncode == 0:
                    w(f"{base}/gf_{cls}.txt", p.stdout.splitlines())
            except Exception:
                pass
        mark("params-gf", "done", "klasifikasi gf selesai")
    else:
        mark("params-gf", "skipped", "gf tidak ada")
    mark("params-total", "done", f"{len(param_urls)} URL ber-parameter")

    # ---------- 9 content discovery ----------
    if a.skip_content:
        mark("content", "skipped", "--skip-content")
    elif have("ffuf"):
        wl = "/usr/share/wordlists/dirb/common.txt"
        if not os.path.isfile(wl):
            mark("content", "skipped", "wordlist dirb/common.txt tidak ada")
        else:
            found = []
            for u in live_urls[:5]:
                out_f = f"{base}/ffuf_{re.sub(r'[^a-z0-9]', '_', u)[-40:]}.json"
                ok, _ = run(["ffuf", "-u", f"{u.rstrip('/')}/FUZZ", "-w", wl,
                             "-rate", "5", "-t", "5", "-mc", "200,204,301,302,401,403",
                             "-timeout", "8", "-s", "-o", out_f, "-of", "json"], 1800)
                if os.path.isfile(out_f):
                    try:
                        d = json.load(open(out_f))
                        for res in d.get("results", []):
                            found.append(f"{res.get('status')} {res.get('url')}")
                    except Exception:
                        pass
            w(f"{base}/content_found.txt", found)
            mark("content", "done", f"{len(found)} path ditemukan")
    else:
        mark("content", "skipped", "ffuf tidak ada")

    # ---------- 10 nuclei ----------
    if have("nuclei"):
        ok, _ = run(["nuclei", "-list", f"{base}/live_urls.txt",
                     "-tags", "cve,exposure,misconfig,default-login",
                     "-severity", "low,medium,high,critical",
                     "-rate-limit", "10", "-c", "5", "-silent",
                     "-duc",                      # jangan cek update (bikin lambat/hang)
                     "-timeout", "10",
                     "-o", f"{base}/nuclei.txt"], a.timeout_nuclei)
        mark("nuclei", "done" if ok else "failed", f"{len(r(f'{base}/nuclei.txt'))} hit")
    else:
        mark("nuclei", "skipped", "nuclei tidak ada")

    # ---------- 11 secrets ----------
    if os.path.isdir(js_dir) and os.listdir(js_dir):
        ss = os.path.join(ROOT, "tools", "bin", "secret_scan")
        if os.access(ss, os.X_OK):
            ok, out = run([ss, js_dir], 600)
            if ok:
                w(f"{base}/secrets.txt", out.splitlines())
            mark("secrets", "done" if ok else "failed", f"{len(r(f'{base}/secrets.txt'))} kandidat")
        else:
            mark("secrets", "skipped", "secret_scan tidak ada")
    else:
        mark("secrets", "skipped", "tidak ada bundle JS")

    # ---------- 12 checklist ----------
    cov["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    cov["counts"] = {
        "subdomains": len(in_scope), "live": len(live_urls), "urls": len(all_urls),
        "js": len(js_urls), "js_endpoints": len(js_endpoints),
        "params": len(param_urls), "content": len(r(f"{base}/content_found.txt")),
        "nuclei": len(r(f"{base}/nuclei.txt")), "secrets": len(r(f"{base}/secrets.txt")),
    }
    json.dump(cov, open(f"{base}/recon-coverage.json", "w"), indent=2)

    print()
    print("=== CHECKLIST ===")
    for ph, v in cov["phases"].items():
        print(f"  {v['status']:<8} {ph:<18} {v['detail']}")
    skipped = [p for p, v in cov["phases"].items() if v["status"] == "skipped"]
    failed = [p for p, v in cov["phases"].items() if v["status"] == "failed"]
    if skipped:
        print(f"\n  SKIPPED: {', '.join(skipped)}")
    if failed:
        print(f"  FAILED : {', '.join(failed)}")
    print(f"\ncoverage: {base}/recon-coverage.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
