import base64
import ipaddress
import json
import os
import re
import socket
import subprocess
import urllib.parse

import common as C

ONLY_443 = False
TOP_N = 200
PER_COUNTRY = 50
SHOW_MS = False
MAX_TEST = 4000
GRACE = 2
WORKERS = 40
FORCE_SNI = "whatsapp.net"
FORCE_INSECURE = True
TEST_URL = "https://www.gstatic.com/generate_204"

SB = os.environ.get("SB_BIN", "/tmp/sb/sing-box")
CFG_DIR = "/tmp/v2cfg"
FPS = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}

BASE = "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/by-country"
SOURCES = [(f"{BASE}/v2ray-base64-{cc}.txt", cc) for cc in ["US", "SG", "HK", "IN", "GB", "NL"]]
EXTRA = [
    "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/v2ray-base64.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/vless.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/vmess.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/trojan.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/trojan.txt",
]
for u in EXTRA:
    SOURCES.append((u, None))


def parse(line):
    try:
        if line.startswith("vmess://"):
            j = json.loads(C.b64d(line[8:]).decode("utf-8", "ignore"))
            return {
                "proto": "vmess", "server": str(j.get("add", "")).strip(), "port": int(j.get("port")),
                "id": str(j.get("id", "")), "tls": j.get("tls", "") == "tls",
                "net": j.get("net", "tcp") or "tcp", "host": j.get("host", "") or "",
                "path": j.get("path", "") or "", "sni": j.get("sni", "") or "",
                "alpn": j.get("alpn", "") or "", "fp": j.get("fp", "") or "",
                "insecure": False, "service": j.get("path", "") or "", "flow": "",
                "htype": j.get("type", "none") or "none", "cipher": j.get("scy") or "auto",
                "aid": int(j.get("aid") or 0), "raw": j,
            }
        u = urllib.parse.urlsplit(line)
        if u.scheme not in ("vless", "trojan") or not u.hostname or not u.port:
            return None
        q = dict(urllib.parse.parse_qsl(u.query))
        sec = q.get("security", "tls" if u.scheme == "trojan" else "none")
        return {
            "proto": u.scheme, "server": u.hostname, "port": u.port,
            "id": urllib.parse.unquote(u.username or ""), "tls": sec == "tls",
            "net": q.get("type", "tcp"), "host": q.get("host", ""), "path": q.get("path", ""),
            "sni": q.get("sni") or q.get("peer") or "", "alpn": q.get("alpn", ""),
            "fp": q.get("fp", ""),
            "insecure": q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true"),
            "service": q.get("serviceName", ""), "flow": q.get("flow", ""),
            "htype": q.get("headerType", "none"), "cipher": "", "aid": 0, "raw": None,
        }
    except Exception:
        return None


def outbound(d):
    t = {"enabled": True, "server_name": d["sni"] or d["host"] or d["server"]}
    if d["insecure"]:
        t["insecure"] = True
    if d["alpn"]:
        t["alpn"] = [a for a in d["alpn"].split(",") if a]
    if d["fp"] in FPS:
        t["utls"] = {"enabled": True, "fingerprint": d["fp"]}
    ob = {"type": d["proto"], "tag": "proxy", "server": d["server"],
          "server_port": d["port"], "tls": t}
    if d["proto"] == "vless":
        ob["uuid"] = d["id"]
        if d["flow"]:
            ob["flow"] = d["flow"]
    elif d["proto"] == "vmess":
        ob["uuid"] = d["id"]
        ob["security"] = d["cipher"]
        ob["alter_id"] = d["aid"]
    elif d["proto"] == "trojan":
        ob["password"] = d["id"]
    net = d["net"]
    if net in ("tcp", ""):
        if d["htype"] not in ("none", ""):
            return None
    elif net == "ws":
        tr = {"type": "ws", "path": d["path"] or "/"}
        if d["host"]:
            tr["headers"] = {"Host": d["host"]}
        ob["transport"] = tr
    elif net == "grpc":
        ob["transport"] = {"type": "grpc", "service_name": d["service"]}
    elif net == "httpupgrade":
        tr = {"type": "httpupgrade", "path": d["path"] or "/"}
        if d["host"]:
            tr["host"] = d["host"]
        ob["transport"] = tr
    elif net in ("h2", "http"):
        tr = {"type": "http", "path": d["path"] or "/"}
        if d["host"]:
            tr["host"] = [d["host"]]
        ob["transport"] = tr
    else:
        return None
    return ob


def final_link(d, line, name):
    if d["proto"] == "vmess":
        j = dict(d["raw"])
        j["ps"] = name
        j["tls"] = "tls"
        if FORCE_SNI:
            j["sni"] = FORCE_SNI
        if FORCE_INSECURE:
            j["insecure"] = "1"
            j["allowInsecure"] = "1"
        return "vmess://" + base64.b64encode(json.dumps(j, separators=(",", ":")).encode()).decode()
    u = urllib.parse.urlsplit(line)
    q = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
    drop = {"allowInsecure", "insecure"}
    if FORCE_SNI:
        drop |= {"sni", "peer"}
    q = [(k, v) for k, v in q if k not in drop]
    if FORCE_SNI:
        q.append(("sni", FORCE_SNI))
    if FORCE_INSECURE:
        q += [("allowInsecure", "1"), ("insecure", "1")]
    new_q = urllib.parse.urlencode(q, quote_via=urllib.parse.quote)
    return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, new_q, "")) + "#" + name


def make_render(d, line):
    def render(name):
        return final_link(d, line, name)
    return render


def test(arg):
    idx, cand = arg
    d = cand["d"]
    ob = outbound(d)
    try:
        ipaddress.ip_address(d["server"])
    except ValueError:
        try:
            ob["server"] = socket.gethostbyname(d["server"])
        except Exception:
            return None
    port = 30000 + idx
    cfg = {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [ob],
    }
    path = f"{CFG_DIR}/{idx}.json"
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen([SB, "run", "-c", path],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ms = None
    try:
        if C.wait_port(p, port, 10):
            ms = C.curl_ms(port, 10, TEST_URL)
    finally:
        p.kill()
        p.wait()
    return ms


def main():
    os.makedirs(CFG_DIR, exist_ok=True)
    state = C.load_json("state/v2ray.json", {})
    geo_db = C.Geo()

    items = {}
    src_stats = []
    total = non_tls = unsupported = 0
    for url, cc in SOURCES:
        try:
            text = C.decode(C.fetch(url))
        except Exception as e:
            print("Failed to fetch", url, e)
            src_stats.append({"url": url, "new": None})
            continue
        count = 0
        for line in text.replace("\r", "").split("\n"):
            line = line.strip()
            if not re.match(r"(?i)^(vless|vmess|trojan)://", line):
                continue
            total += 1
            d = parse(line)
            if not d or not d["server"]:
                unsupported += 1
                continue
            if not d["tls"]:
                non_tls += 1
                continue
            if ONLY_443 and d["port"] != 443:
                continue
            if d["proto"] == "vmess":
                raw = {k: v for k, v in d["raw"].items() if k != "ps"}
                key = "vmess:" + json.dumps(raw, sort_keys=True)
            else:
                key = line.split("#")[0]
            if FORCE_SNI:
                d["sni"] = FORCE_SNI
            if FORCE_INSECURE:
                d["insecure"] = True
            if outbound(d) is None:
                unsupported += 1
                continue
            if key not in items:
                items[key] = {"key": key, "d": d, "line": line, "cc": cc}
                count += 1
        print(f"{count} new from {url}")
        src_stats.append({"url": url, "new": count})
    print(f"Seen {total} configs, dropped {non_tls} without TLS and {unsupported} unsupported")

    hosts = sorted({v["d"]["server"] for v in items.values() if v["cc"] is None})
    geo = geo_db.lookup_hosts(hosts)

    cands = []
    for v in items.values():
        cc = v["cc"] or geo.get(v["d"]["server"], "XX")
        cands.append({"key": v["key"], "d": v["d"], "cc": cc,
                      "render": make_render(v["d"], v["line"])})

    todo = C.pick_candidates(cands, state, MAX_TEST)
    print("Configs to test:", len(todo))
    results = C.run_parallel(test, list(enumerate(todo)), WORKERS)
    tested = list(zip(todo, results))
    working = sum(1 for _, ms in tested if ms is not None)
    print(f"Working: {working} / {len(todo)}")

    entries, new_state, kept = C.build_entries(tested, state, GRACE)
    stats = {"title": "V2Ray TLS (sing-box), SNI " + (FORCE_SNI or "original"),
             "sources": src_stats, "candidates": len(cands), "tested": len(todo),
             "working": working, "kept": kept}
    C.publish("v2ray", entries, new_state, stats, TOP_N, PER_COUNTRY, SHOW_MS)


if __name__ == "__main__":
    main()
