#!/usr/bin/env python3
"""Quantum-readiness check for websites. Needs only Python 3.8+; nothing to install.

  python pqc_check.py mysite.example            check one site
  python pqc_check.py sites.txt                 check a list, one site per line

It opens up to six ordinary TLS connections per site, as a browser would. It logs in to nothing,
sends no attack traffic and tests one port only. Check only sites you own or have written permission to check.
"""
import csv, datetime, html, os, re, socket, ssl, struct, sys

HYBRID = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
CLASSIC = {0x001D: "X25519", 0x0017: "P-256"}
HRR = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
TIMEOUT = 8

def client_hello(host, group):
    """TLS 1.3 hello that offers one key-exchange group and sends no key share.
    A server that supports the group must name it in a HelloRetryRequest (RFC 8446, 4.1.4)."""
    ext = lambda t, b: struct.pack("!HH", t, len(b)) + b
    exts = b""
    if not re.fullmatch(r"[\d.]+|.*:.*", host):
        n = host.encode("idna")
        exts += ext(0, struct.pack("!HBH", len(n) + 3, 0, len(n)) + n)
    exts += ext(10, struct.pack("!HH", 2, group))
    sig = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906]
    exts += ext(13, struct.pack("!H", 2 * len(sig)) + b"".join(struct.pack("!H", s) for s in sig))
    exts += ext(43, b"\x02\x03\x04") + ext(51, b"\x00\x00")
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + struct.pack("!H4H", 8, 0x1301, 0x1302, 0x1303, 0x00FF)
    body += b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

def read_exact(s, n):
    d = b""
    while len(d) < n:
        c = s.recv(n - len(d))
        if not c: raise EOFError
        d += c
    return d

def probe(host, port, group):
    """True: supported. False: server refused. None: no clear answer."""
    try:
        with socket.create_connection((host, port), TIMEOUT) as s:
            s.settimeout(TIMEOUT); s.sendall(client_hello(host, group))
            typ, _, n = struct.unpack("!BHH", read_exact(s, 5)); d = read_exact(s, n)
    except (OSError, EOFError, UnicodeError): return None
    if typ == 21: return False if len(d) == 2 and d[1] in (40, 47, 70, 71) else None
    if typ != 22 or len(d) < 44 or d[0] != 2 or d[6:38] != HRR: return None
    p = 38 + 1 + d[38] + 3; end = p + 2 + struct.unpack_from("!H", d, p)[0]; p += 2
    while p + 4 <= min(end, len(d)):
        t, l = struct.unpack_from("!HH", d, p)
        if t == 51 and l == 2: return struct.unpack_from("!H", d, p + 4)[0] == group
        p += 4 + l
    return None

def der(b, p):
    t = b[p]; l = b[p + 1]; p += 2
    if l & 0x80: k = l & 0x7F; l = int.from_bytes(b[p:p + k], "big"); p += k
    return t, p, p + l
def kids(b, a, z):
    out = []
    while a < z: t, s, e = der(b, a); out.append((t, s, e, a)); a = e
    return out

def certificate(host, port):
    """Key type and expiry of the site's certificate, plus the TLS version negotiated."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), TIMEOUT) as raw, c.wrap_socket(raw, server_hostname=host) as s:
        ver, b = s.version(), s.getpeercert(True)
    _, a, z = der(b, 0); tbs = kids(b, *kids(b, a, z)[0][1:3]); tbs = tbs[1:] if tbs[0][0] == 0xA0 else tbs
    t, s1, e1, _ = kids(b, *tbs[3][1:3])[1]; exp = b[s1:e1].decode()
    if t == 0x17: exp = ("20" if int(exp[:2]) < 50 else "19") + exp
    alg, bits = kids(b, *tbs[5][1:3])[:2]; oid = b[kids(b, *alg[1:3])[0][1]:kids(b, *alg[1:3])[0][2]].hex()
    if oid == "2a864886f70d010101":
        _, x, y = der(b, bits[1] + 1); _, x, y = der(b, x); key = f"RSA {int.from_bytes(b[x:y], 'big').bit_length()}"
    elif oid == "2a8648ce3d0201": key = f"ECDSA {(bits[2] - bits[1] - 2) * 4}"
    elif oid.startswith("6086480165030403") and oid[16:] in ("11", "12", "13"): key = "ML-DSA (quantum-safe)"
    elif oid == "2b6570": key = "Ed25519"
    else: key = "Other (" + oid + ")"
    return ver, key, f"{exp[:4]}-{exp[4:6]}-{exp[6:8]}"

def check(entry):
    m = re.fullmatch(r"(?:https?://)?(\[[^\]]+\]|[^/:\s]+)(?::(\d+))?(?:/.*)?", entry.strip())
    r = dict(site=entry.strip(), result="Could not check", key_exchange="", tls="", certificate="", expires="", meaning="", next_step="")
    if not m: r["meaning"] = "Not a valid site name."; r["next_step"] = "Correct the entry in your list."; return r
    host, port = m[1].strip("[]"), int(m[2] or 443)
    try: r["tls"], r["certificate"], r["expires"] = certificate(host, port)
    except Exception as e: r["meaning"] = f"No secure connection ({type(e).__name__})."; r["next_step"] = "Check the name, or whether the site blocks automated checks."; return r
    got = {g: probe(host, port, g) for g in HYBRID}; yes = [HYBRID[g] for g, v in got.items() if v]
    if yes:
        r.update(result="Key exchange ready", key_exchange=", ".join(yes),
          meaning="Traffic can be protected against being recorded now and decrypted later, when the visitor's browser also supports it.",
          next_step="Confirm the same for internal links, apps and partners. Plan the later move to quantum-safe certificates.")
        return r
    base = {g: probe(host, port, g) for g in CLASSIC}; old = [CLASSIC[g] for g, v in base.items() if v]
    if old and all(v is False for v in got.values()):
        r.update(result="Not yet ready", key_exchange=", ".join(old) + " only",
          meaning="Traffic recorded today could be decrypted by a future quantum computer.",
          next_step="Ask who runs the web server, CDN or firewall when hybrid ML-KEM will be switched on.")
    elif r["tls"] in ("TLSv1.2", "TLSv1.1", "TLSv1") and all(v is not True for v in base.values()):
        r.update(result="Not yet ready", key_exchange="No TLS 1.3 found", meaning="Quantum-safe key exchange needs TLS 1.3, which this site did not offer.", next_step="Plan the upgrade to TLS 1.3 first.")
    else: r.update(result="Unclear", meaning="The site answered in a way this tool cannot interpret.", next_step="Check by hand, for example in a browser's security panel.")
    if r["certificate"] == "ECDSA 256": r["next_step"] += " Also ask for a P-384 or stronger certificate: CERT-In advised this on 4 December 2026."
    return r

def report(rows, path):
    e = html.escape; n = lambda k: sum(r["result"] == k for r in rows)
    col = {"Key exchange ready": "#0b6b4a", "Not yet ready": "#b3261e"}
    body = "".join(f"<tr><td>{e(r['site'])}</td><td style='color:{col.get(r['result'], '#444')}'><b>{e(r['result'])}</b></td><td>{e(r['key_exchange'])}</td><td>{e(r['certificate'])}<br><small>{e('expires ' + r['expires'] if r['expires'] else '')}</small></td><td>{e(r['meaning'])}<br><b>Next:</b> {e(r['next_step'])}</td></tr>" for r in rows)
    open(path, "w", encoding="utf-8").write(f"""<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Quantum-readiness check</title>
<style>body{{font:16px/1.55 'Hanken Grotesk',system-ui,sans-serif;max-width:1080px;margin:0 auto;padding:44px 24px;color:#0d2f25;background:#fff}}h1{{font-size:38px;line-height:1.1;letter-spacing:-.025em;margin:0 0 12px}}h2{{font-size:22px;margin:40px 0 8px}}table{{border-collapse:collapse;width:100%;margin-top:28px}}td,th{{text-align:left;vertical-align:top;padding:14px 16px 14px 0;border-bottom:1px solid #cfe8db}}th{{color:#4d685f;font-weight:500;border-bottom:2px solid #0d2f25}}div{{overflow-x:auto}}small{{color:#4d685f}}</style>
<h1>Quantum-readiness check</h1><p>{datetime.date.today():%d %B %Y}. Sites checked: {len(rows)}. Key exchange ready: {n('Key exchange ready')}. Not yet ready: {n('Not yet ready')}. Unclear or unreachable: {len(rows) - n('Key exchange ready') - n('Not yet ready')}.</p>
<div><table><tr><th>Site</th><th>Result</th><th>Key exchange</th><th>Certificate key</th><th>What it means</th></tr>{body}</table></div>
<h2>Limits of this check</h2><p>It looks only at the public connection to each site, from one place at one time. It does not see core banking, payment switches, HSMs, mobile apps, backups or suppliers. It is not a security audit or a compliance finding. It reads the website's own certificate, not the whole chain. RSA and ECDSA certificates are still normal today; replacing them is a later step than key exchange.</p></html>""")

def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return
    sites = []
    for x in a: sites += [l.split("#")[0].strip() for l in open(x, encoding="utf-8-sig")] if os.path.isfile(x) else [x]
    sites = list(dict.fromkeys(s for s in sites if s))
    print(f"About to check {len(sites)} site(s). Only check sites you own or have written permission to check.")
    if input("Type yes to continue: ").strip().lower() != "yes": return
    rows = []
    for s in sites:
        r = check(s); rows.append(r); print(f"  {r['site']}: {r['result']}  {r['key_exchange']}  {r['certificate']}")
    with open("pqc-results.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, rows[0].keys()); w.writeheader()
        w.writerows({k: ("'" + v if v[:1] in "=+-@" and v else v) for k, v in r.items()} for r in rows)
    report(rows, "pqc-report.html"); print("Saved pqc-report.html (open in a browser) and pqc-results.csv")
if __name__ == "__main__": main()
