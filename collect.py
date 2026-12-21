#!/usr/bin/env python3
"""Collect public proxy configs (Iranian repos first), test with xray,
check TCP reachability from Iranian nodes (check-host.net).
IRAN_CHECK_MODE=split (default): sub.txt keeps all tested configs and
sub_iranok.txt lists those open from Iranian nodes.
IRAN_CHECK_MODE=remove: configs closed from Iran are dropped from sub.txt.
Iran-hosted configs that were not tested successfully go to docs/sub_ir.txt.
Supports vless / vmess / trojan (TLS or Reality) and shadowsocks (no plugin).
Names: "Moj_shecan <flag><number>" per exit country."""
import base64, json, os, random, re, socket, subprocess, tempfile
import threading, time
import urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, parse_qs, unquote, quote

OUT_DIR = "docs"
NAME_PREFIX = "Moj_shecan"
TOP_N = int(os.getenv("TOP_N", "120"))
CHECK_POOL = int(os.getenv("CHECK_POOL", "150"))
CHECK_BUDGET_MIN = int(os.getenv("CHECK_BUDGET_MIN", "15"))
IRAN_EXTRA = int(os.getenv("IRAN_EXTRA", "60"))
GEO_MAX = int(os.getenv("GEO_MAX", "5000"))
MAX_CANDIDATES = int(os.getenv("MAX_CANDIDATES", "1500"))
IRAN_SHARE = 0.7
WORKERS = int(os.getenv("WORKERS", "30"))
MAX_PER_HOST = 2
CURL_TIMEOUT = 8
GH_TOKEN = os.getenv("GH_TOKEN", "")

REQUIRED = [
    "https://www.youtube.com/generate_204",
    "https://web.telegram.org/",
    "https://www.instagram.com/",
]
OPTIONAL = [
    "https://claude.ai/",
    "https://labs.google/",
]

SEARCH_QUERIES = [
    "فیلترشکن", "کانفیگ v2ray", "v2ray ایران", "vless iran",
    "persian v2ray", "iran v2ray config", "free v2ray subscription",
]
FILE_HINT = re.compile(
    r"(sub|config|v2ray|vless|vmess|trojan|mix|all|proxy|reality|ss|normal)", re.I)

SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "chacha20-poly1305", "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}

CH = "https://check-host.net"
CH_HEADERS = {"Accept": "application/json", "User-Agent": "Mozilla/5.0"}

_lock = threading.Lock()
_port = [20000]


def next_port():
    with _lock:
        _port[0] += 1
        return _port[0]


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


def http(url, headers=None, timeout=30):
    h = {"User-Agent": "Mozilla/5.0"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


def fetch(url):
    try:
        return http(url)
    except Exception as e:
        print(f"[skip] {url}: {e}")
        return ""


def gh_json(url):
    h = {"Accept": "application/vnd.github+json"}
    if GH_TOKEN:
        h["Authorization"] = "Bearer " + GH_TOKEN
    try:
        return json.loads(http(url, h))
    except Exception as e:
        print(f"[gh skip] {url}: {e}")
        return None


def discover():
    """Find raw file URLs inside recently-updated GitHub repos."""
    since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")
    repos = []
    for q in SEARCH_QUERIES:
        url = ("https://api.github.com/search/repositories?q="
               + quote(f"{q} pushed:>{since}")
               + "&sort=updated&order=desc&per_page=20")
        data = gh_json(url)
        time.sleep(2)
        for it in (data or {}).get("items", []):
            if it["full_name"] not in [r[0] for r in repos]:
                repos.append((it["full_name"], it.get("default_branch", "main")))
    repos = repos[:60]
    print(f"discovered repos: {len(repos)}")

    def files_of(repo):
        full, br = repo
        tree = gh_json(f"https://api.github.com/repos/{full}/git/trees/{br}?recursive=1")
        out = []
        for n in (tree or {}).get("tree", []):
            if n.get("type") != "blob" or n.get("size", 0) > 4_000_000:
                continue
            path = n["path"]
            name = path.rsplit("/", 1)[-1]
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            if ext in ("", "txt", "yaml", "yml", "json", "md") and FILE_HINT.search(path):
                out.append(f"https://raw.githubusercontent.com/{full}/{br}/{quote(path)}")
        return out[:8]

    with ThreadPoolExecutor(8) as ex:
        groups = list(ex.map(files_of, repos))
    return [u for g in groups for u in g]


LINK_RE = re.compile(r"(?<![A-Za-z0-9])(?:vless|vmess|trojan|ss)://[^\s\"'<>]+")


def extract_links(text):
    text = text.strip()
    links = LINK_RE.findall(text)
    if not links:
        try:
            links = LINK_RE.findall(b64d(text))
        except Exception:
            links = []
    return links


def parse_ss(link):
    body = link[5:].split("#", 1)[0]
    if "?" in body:
        body, query = body.split("?", 1)
        if "plugin" in query:
            return None
    body = body.rstrip("/")
    if "@" in body:
        userinfo, hp = body.rsplit("@", 1)
        ui = unquote(userinfo)
        cred = ui if ":" in ui else b64d(userinfo)
    else:
        cred, hp = b64d(body).rsplit("@", 1)
    method, password = cred.split(":", 1)
    host, port = hp.rsplit(":", 1)
    host = host.strip("[]")
    port = int(port.strip("/"))
    if method not in SS_METHODS:
        return None
    outbound = {
        "protocol": "shadowsocks",
        "settings": {"servers": [{"address": host, "port": port,
                                  "method": method, "password": password}]},
        "streamSettings": {"network": "tcp"},
    }
    return ("ss", host, port, password, method), outbound, host, port


def parse(link):
    """Return (key, xray_outbound, host, port) or None."""
    try:
        scheme = link.split("://", 1)[0]
        if scheme == "ss":
            return parse_ss(link)

        if scheme == "vmess":
            d = json.loads(b64d(link[8:]))
            host, port = d["add"], int(d["port"])
            net = d.get("net", "tcp")
            if d.get("tls") != "tls":
                return None
            if d.get("allowInsecure") in (1, "1", True, "true"):
                return None
            q = {
                "sni": d.get("sni") or d.get("host") or host,
                "path": d.get("path", "/"),
                "host": d.get("host", ""),
                "serviceName": d.get("path", ""),
                "fp": d.get("fp", "chrome"),
                "alpn": d.get("alpn", ""),
            }
            user = {"id": d["id"], "alterId": int(d.get("aid", 0)), "security": "auto"}
            proto = "vmess"
            settings = {"vnext": [{"address": host, "port": port, "users": [user]}]}
            security = "tls"
            ident = d["id"]
        else:
            u = urlparse(link)
            host, port = u.hostname, u.port
            if not host or not port:
                return None
            qs = {k: v[0] for k, v in parse_qs(u.query).items()}
            net = qs.get("type", "tcp")
            security = qs.get("security", "none")
            if security not in ("tls", "reality"):
                return None
            if qs.get("allowInsecure") in ("1", "true") or qs.get("insecure") in ("1", "true"):
                return None
            q = {
                "sni": qs.get("sni") or qs.get("host") or host,
                "path": unquote(qs.get("path", "/")),
                "host": qs.get("host", ""),
                "serviceName": qs.get("serviceName", ""),
                "fp": qs.get("fp", "chrome"),
                "alpn": qs.get("alpn", ""),
                "pbk": qs.get("pbk", ""),
                "sid": qs.get("sid", ""),
                "spx": qs.get("spx", ""),
            }
            ident = unquote(u.username or "")
            if not ident:
                return None
            if scheme == "vless":
                user = {"id": ident, "encryption": "none"}
                if qs.get("flow"):
                    user["flow"] = qs["flow"]
                proto = "vless"
                settings = {"vnext": [{"address": host, "port": port, "users": [user]}]}
            elif scheme == "trojan":
                proto = "trojan"
                settings = {"servers": [{"address": host, "port": port, "password": ident}]}
            else:
                return None

        if net not in ("tcp", "ws", "grpc"):
            return None

        stream = {"network": net, "security": security}
        if security == "tls":
            tls = {"serverName": q["sni"], "fingerprint": q.get("fp") or "chrome"}
            if q.get("alpn"):
                tls["alpn"] = q["alpn"].split(",")
            stream["tlsSettings"] = tls
        else:
            if not q.get("pbk"):
                return None
            stream["realitySettings"] = {
                "serverName": q["sni"],
                "fingerprint": q.get("fp") or "chrome",
                "publicKey": q["pbk"],
                "shortId": q.get("sid", ""),
                "spiderX": q.get("spx", ""),
            }
        if net == "ws":
            ws = {"path": q["path"]}
            if q["host"]:
                ws["headers"] = {"Host": q["host"]}
            stream["wsSettings"] = ws
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": q["serviceName"]}

        outbound = {"protocol": proto, "settings": settings, "streamSettings": stream}
        key = (scheme, host, port, ident, net, q.get("path"), q.get("serviceName"))
        return key, outbound, host, port
    except Exception:
        return None


def tcp_alive(host, port):
    try:
        with socket.create_connection((host, port), timeout=4):
            return True
    except Exception:
        return False


def curl(port, url):
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{time_total}",
             "--socks5-hostname", f"127.0.0.1:{port}",
             "--max-time", str(CURL_TIMEOUT), url],
            capture_output=True, text=True, timeout=CURL_TIMEOUT + 3)
        code, t = r.stdout.split()
        return code != "000", float(t)
    except Exception:
        return False, 99.0


def flag(cc):
    if not cc or len(cc) != 2 or not cc.isalpha():
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper())


def get_country(port):
    for url, kind in (("https://api.country.is", "json"),
                      ("http://ip-api.com/line/?fields=countryCode", "line")):
        try:
            r = subprocess.run(
                ["curl", "-s", "--socks5-hostname", f"127.0.0.1:{port}",
                 "--max-time", "6", url],
                capture_output=True, text=True, timeout=9)
            out = r.stdout.strip()
            cc = json.loads(out).get("country", "") if kind == "json" else out
            if len(cc) == 2 and cc.isalpha():
                return cc.upper()
        except Exception:
            continue
    return ""


def resolve(h):
    try:
        return h, socket.gethostbyname(h)
    except Exception:
        return h, None


def countries(hosts):
    """Country code of each server address (where the server is hosted)."""
    with ThreadPoolExecutor(50) as ex:
        ips = {h: ip for h, ip in ex.map(resolve, hosts) if ip}
    uniq = list(set(ips.values()))
    m = {}
    for i in range(0, len(uniq), 100):
        chunk = uniq[i:i + 100]
        try:
            body = json.dumps([{"query": ip, "fields": "countryCode,query"}
                               for ip in chunk]).encode()
            req = urllib.request.Request(
                "http://ip-api.com/batch", data=body,
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                for x in json.loads(r.read()):
                    m[x["query"]] = x.get("countryCode", "")
        except Exception as e:
            print(f"[geo skip] {e}")
        if i + 100 < len(uniq):
            time.sleep(4.5)  # free API limit for batch requests
    return {h: m.get(ip, "") for h, ip in ips.items()}


def test(item):
    link, outbound, host = item
    port = next_port()
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"udp": False}}],
        "outbounds": [outbound],
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
        path = f.name
    p = subprocess.Popen(["xray", "run", "-c", path],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(30):
            if tcp_alive("127.0.0.1", port):
                break
            time.sleep(0.1)
        else:
            return None
        total = 0.0
        for url in REQUIRED:
            ok, t = curl(port, url)
            if not ok:
                return None
            total += t
        score = len(REQUIRED)
        for url in OPTIONAL:
            ok, _ = curl(port, url)
            score += 1 if ok else 0
        cc = get_country(port)
        return link, score, total / len(REQUIRED), host, cc
    finally:
        p.kill()
        try:
            os.unlink(path)
        except OSError:
            pass


# ---------- TCP check from Iranian nodes (check-host.net) ----------

CH_STATS = {}
_stats_lock = threading.Lock()
_samples = [0]


def bump(key):
    with _stats_lock:
        CH_STATS[key] = CH_STATS.get(key, 0) + 1


def ch_get(path, tries=3):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(CH + path, headers=CH_HEADERS)
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            last = e
            bump(f"http_{e.code}")
            if e.code in (429, 502, 503, 504) and i < tries - 1:
                time.sleep(6 * (i + 1))
                continue
            raise
        except Exception as e:
            last = e
            bump(type(e).__name__)
            if i < tries - 1:
                time.sleep(3)
                continue
            raise
    raise last


def iran_nodes():
    """Up to 3 Iranian check-host nodes, one per network when possible."""
    names, seen_asn = [], set()
    try:
        data = ch_get("/nodes/hosts")
        nodes = data.get("nodes", data)
        for name, info in nodes.items():
            if not re.match(r"^ir\d+\.", name):
                continue
            asn = info.get("asn") if isinstance(info, dict) else None
            if asn and asn in seen_asn:
                continue
            if asn:
                seen_asn.add(asn)
            names.append(name)
    except Exception as e:
        print(f"[check-host nodes] {e}")
    if not names:
        names = [f"ir{i}.node.check-host.net" for i in (1, 3, 5)]
    return names[:3]


def judge(res):
    """Count (open, blocked, pending) nodes in a check-result response."""
    ok = bad = pend = 0
    if not isinstance(res, dict):
        return 0, 0, 1
    for v in res.values():
        if v is None:
            pend += 1
            continue
        first = v[0] if isinstance(v, list) and v else None
        if isinstance(first, dict) and "error" in first:
            bad += 1
        elif isinstance(first, dict) and "time" in first:
            ok += 1
        else:
            bump("odd_format")
            if _samples[0] < 3:
                _samples[0] += 1
                print(f"[check-host sample] {str(v)[:200]}")
    return ok, bad, pend


def tcp_from_iran(host, port, nodes, deadline):
    """True: open from at least one Iranian node.
    False: failed from at least two Iranian nodes and none succeeded.
    None: unknown (no answer, API error, IPv6, out of time budget)."""
    if ":" in host:
        bump("skip_ipv6")
        return None
    if time.time() > deadline:
        bump("skip_budget")
        return None
    try:
        q = "&".join(["host=" + quote(f"{host}:{port}", safe="")]
                     + ["node=" + n for n in nodes])
        start = ch_get("/check-tcp?" + q)
        rid = start.get("request_id") if isinstance(start, dict) else None
        if not rid:
            bump("no_request_id")
            return None
        time.sleep(4)
        res = {}
        for _ in range(7):
            res = ch_get("/check-result/" + rid)
            ok, bad, pend = judge(res)
            if ok or pend == 0:
                break
            time.sleep(3)
        ok, bad, pend = judge(res)
        if ok:
            bump("open")
            return True
        need = 2 if len(nodes) >= 2 else 1
        if bad >= need:
            bump("blocked")
            return False
        bump("unknown_pending" if pend else "unknown_few_answers")
        return None
    except Exception:
        bump("exception")
        return None


def iran_filter(items):
    """items: list of (link, cc).
    Returns (kept, removed_links, verdict_by_link)."""
    if os.getenv("IRAN_CHECK", "1") != "1" or not items:
        return items, set(), {}
    nodes = iran_nodes()
    print(f"iran check nodes: {nodes}")
    deadline = time.time() + CHECK_BUDGET_MIN * 60

    def one(it):
        r = parse(it[0])
        if not r:
            return None
        time.sleep(random.uniform(0.5, 1.5))
        return tcp_from_iran(r[2], r[3], nodes, deadline)

    with ThreadPoolExecutor(2) as ex:
        verdicts = list(ex.map(one, items))
    usable = sum(1 for v in verdicts if v is not None)
    n_open = sum(1 for v in verdicts if v is True)
    n_bad = sum(1 for v in verdicts if v is False)
    print(f"iran check: usable={usable}/{len(items)} open={n_open} blocked={n_bad}")
    print(f"iran check details: {CH_STATS}")
    if usable < max(5, int(len(items) * 0.25)):
        print("iran check unreliable; filter skipped")
        return items, set(), {}
    verdict = {it[0]: v for it, v in zip(items, verdicts)}
    kept = [it for it, v in zip(items, verdicts) if v is not False]
    removed = {it[0] for it, v in zip(items, verdicts) if v is False}
    return kept, removed, verdict


def rename(link, name):
    if link.startswith("vmess://"):
        d = json.loads(b64d(link[8:]))
        d["ps"] = name
        return "vmess://" + base64.b64encode(json.dumps(d).encode()).decode()
    return link.split("#", 1)[0] + "#" + quote(name)


def write_sub(path, lines):
    with open(path, "w") as f:
        f.write(base64.b64encode("\n".join(lines).encode()).decode())


def numbered(items, prefix):
    """items: list of (link, cc). Group by country and number each group."""
    counters, lines = {}, []
    for link, cc in sorted(items, key=lambda x: x[1]):
        counters[cc] = counters.get(cc, 0) + 1
        lines.append(rename(link, f"{prefix} {flag(cc)}{counters[cc]}"))
    return lines, counters


def main():
    manual = [l.strip() for l in open("sources.txt")
              if l.strip() and not l.startswith("#")]
    found = discover()
    print(f"discovered files: {len(found)}, manual sources: {len(manual)}")

    urls = [(u, True) for u in found] + [(u, False) for u in manual]
    with ThreadPoolExecutor(16) as ex:
        texts = list(ex.map(lambda x: fetch(x[0]), urls))

    seen, iran, other = set(), [], []
    for (url, is_iran), text in zip(urls, texts):
        for link in extract_links(text):
            r = parse(link)
            if not r:
                continue
            key, outbound, host, port = r
            if key in seen:
                continue
            seen.add(key)
            (iran if is_iran else other).append((link, outbound, host, port))
    print(f"candidates: iran-repos={len(iran)} other={len(other)}")

    random.shuffle(iran)
    random.shuffle(other)

    # servers physically hosted in Iran (usually unreachable from the runner)
    pool = iran + other
    random.shuffle(pool)
    pool = pool[:GEO_MAX]
    geo = countries(sorted({c[2] for c in pool}))
    ir_hosted = [c for c in pool if geo.get(c[2]) == "IR"]
    print(f"geo-checked: {len(pool)}, hosted in Iran: {len(ir_hosted)}")

    n_iran = int(MAX_CANDIDATES * IRAN_SHARE)
    cands = iran[:n_iran] + other[:MAX_CANDIDATES - min(len(iran), n_iran)]

    # make sure every Iran-hosted config gets a real test attempt too
    in_cands = {c[0] for c in cands}
    cands += [c for c in ir_hosted if c[0] not in in_cands]

    with ThreadPoolExecutor(100) as ex:
        alive = list(ex.map(lambda c: tcp_alive(c[2], c[3]), cands))
    cands = [c for c, a in zip(cands, alive) if a]
    print(f"tcp reachable: {len(cands)}")

    with ThreadPoolExecutor(WORKERS) as ex:
        results = [r for r in ex.map(test, [(c[0], c[1], c[2]) for c in cands]) if r]
    print(f"passed full test: {len(results)}")

    results.sort(key=lambda r: (-r[1], r[2]))
    per_host, pool_final = {}, []
    for link, score, lat, host, cc in results:
        if per_host.get(host, 0) >= MAX_PER_HOST:
            continue
        per_host[host] = per_host.get(host, 0) + 1
        pool_final.append((link, cc or "ZZ"))
        if len(pool_final) >= CHECK_POOL:
            break

    # TCP check from Iranian nodes
    mode = os.getenv("IRAN_CHECK_MODE", "split")
    kept, removed, verdict = iran_filter(pool_final)
    if mode == "remove":
        final = kept[:TOP_N]
    else:
        final = pool_final[:TOP_N]
        removed = set()
    iran_ok = [it for it in pool_final if verdict.get(it[0]) is True]

    os.makedirs(OUT_DIR, exist_ok=True)

    # Iran-hosted configs that did not pass the test: separate, untested list
    have = {l for l, _ in final}
    random.shuffle(ir_hosted)
    extra = [c[0] for c in ir_hosted
             if c[0] not in have and c[0] not in removed][:IRAN_EXTRA]
    if extra:
        ir_lines = [rename(l, f"{NAME_PREFIX}_IR {flag('IR')}{i + 1}")
                    for i, l in enumerate(extra)]
        write_sub(f"{OUT_DIR}/sub_ir.txt", ir_lines)
    print(f"iran-hosted untested list: {len(extra)}")

    if not final:
        print("nothing passed; keeping previous sub.txt")
        return

    lines, counters = numbered(final, NAME_PREFIX)
    write_sub(f"{OUT_DIR}/sub.txt", lines)

    if iran_ok:
        ok_lines, _ = numbered(iran_ok, f"{NAME_PREFIX}_OK")
        write_sub(f"{OUT_DIR}/sub_iranok.txt", ok_lines)

    with open(f"{OUT_DIR}/stats.json", "w") as f:
        json.dump({"updated_utc": time.strftime("%Y-%m-%d %H:%M"),
                   "count": len(final), "mode": mode,
                   "iran_tested": counters.get("IR", 0),
                   "iran_open_from_check": len(iran_ok),
                   "iran_check_removed": len(removed),
                   "iran_untested_list": len(extra)}, f)
    print(f"published {len(final)} configs "
          f"(mode={mode}, iran-open={len(iran_ok)}, removed={len(removed)})")


if __name__ == "__main__":
    main()
