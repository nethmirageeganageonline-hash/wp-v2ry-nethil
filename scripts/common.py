import base64
import bisect
import csv
import io
import ipaddress
import json
import os
import random
import socket
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

DB_URLS = [
    "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv4.csv",
    "https://cdn.jsdelivr.net/npm/@ip-location-db/geolite2-country/geolite2-country-ipv4.csv",
]


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


def b64d(s):
    s = "".join(s.split())
    s += "=" * (-len(s) % 4)
    if "-" in s or "_" in s:
        return base64.urlsafe_b64decode(s)
    return base64.b64decode(s)


def decode(text):
    t = text.strip()
    if "://" in t:
        return t
    try:
        return b64d(t).decode("utf-8", "ignore")
    except Exception:
        return t


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)


class Geo:
    def __init__(self):
        self.rows = []
        self.starts = []
        for url in DB_URLS:
            try:
                text = fetch(url, timeout=90)
                rows = []
                for row in csv.reader(io.StringIO(text)):
                    if len(row) < 3:
                        continue
                    try:
                        s = int(ipaddress.IPv4Address(row[0].strip()))
                        e = int(ipaddress.IPv4Address(row[1].strip()))
                    except Exception:
                        continue
                    rows.append((s, e, row[2].strip()))
                if rows:
                    rows.sort()
                    self.rows = rows
                    self.starts = [r[0] for r in rows]
                    print(f"Loaded {len(rows)} country ranges from {url}")
                    return
            except Exception as ex:
                print("Country database failed:", url, ex)
        print("WARNING: no country database loaded, unknown countries will be XX")

    def host_country(self, host):
        try:
            ip = socket.gethostbyname(host)
            n = int(ipaddress.IPv4Address(ip))
        except Exception:
            return host, None
        i = bisect.bisect_right(self.starts, n) - 1
        if i >= 0 and n <= self.rows[i][1]:
            return host, self.rows[i][2]
        return host, None

    def lookup_hosts(self, hosts):
        geo = {}
        if not self.rows:
            return geo
        with ThreadPoolExecutor(max_workers=20) as ex:
            for host, cc in ex.map(self.host_country, hosts):
                if cc:
                    geo[host] = cc
        print(f"Country found for {len(geo)} / {len(hosts)} hosts")
        return geo


def pick_candidates(cands, state, max_test):
    if len(cands) <= max_test:
        return cands
    prev = [c for c in cands if c["key"] in state]
    rest = [c for c in cands if c["key"] not in state]
    random.shuffle(rest)
    return prev + rest[:max(0, max_test - len(prev))]


def run_parallel(fn, items, workers):
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(fn, items))


def wait_port(proc, port, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def curl_ms(port, timeout, url):
    r = subprocess.run(
        ["curl", "-s", "-o", "/dev/null", "-m", str(timeout),
         "-w", "%{http_code} %{time_total}",
         "--socks5-hostname", f"127.0.0.1:{port}", url],
        capture_output=True, text=True)
    try:
        code, t = r.stdout.split()[:2]
        if code == "204":
            return max(1, int(float(t) * 1000))
    except Exception:
        pass
    return None


def build_entries(tested, state, grace):
    entries, new_state, kept = [], {}, 0
    for cand, ms in tested:
        key = cand["key"]
        old = state.get(key)
        if ms is not None:
            new_state[key] = {"fails": 0, "ms": ms}
            use = ms
        elif old and old.get("fails", 0) + 1 < grace:
            new_state[key] = {"fails": old.get("fails", 0) + 1, "ms": old.get("ms", 9999)}
            use = new_state[key]["ms"]
            kept += 1
        else:
            continue
        entries.append({"cc": cand["cc"], "ms": use, "render": cand["render"]})
    return entries, new_state, kept


def label(cc, ms, show_ms):
    return f"{cc}-{ms}ms" if show_ms else cc


def _write_pair(plain_path, b64_path, links):
    plain = "\n".join(links) + "\n"
    if plain_path:
        with open(plain_path, "w") as f:
            f.write(plain)
    with open(b64_path, "w") as f:
        f.write(base64.b64encode(plain.encode()).decode())


def write_lists(prefix, entries, top_n, per_country, show_ms):
    entries = sorted(entries, key=lambda e: e["ms"])
    groups = {}
    for e in entries:
        groups.setdefault(e["cc"], []).append(e)

    best = []
    rank = 0
    while len(best) < top_n:
        added = False
        for cc in sorted(groups):
            if rank < len(groups[cc]) and len(best) < top_n:
                best.append(groups[cc][rank])
                added = True
        if not added:
            break
        rank += 1
    best.sort(key=lambda e: (e["cc"], e["ms"]))

    links = [e["render"](label(e["cc"], e["ms"], show_ms)) for e in best]
    _write_pair(f"{prefix}-working-plain.txt", f"{prefix}-working-base64.txt", links)

    os.makedirs("by-country", exist_ok=True)
    for name in os.listdir("by-country"):
        if name.startswith(prefix + "-"):
            os.remove(os.path.join("by-country", name))
    for cc, items in groups.items():
        items = items[:per_country]
        links = [e["render"](label(e["cc"], e["ms"], show_ms)) for e in items]
        _write_pair(None, f"by-country/{prefix}-{cc}-base64.txt", links)


def publish(prefix, entries, new_state, stats, top_n, per_country, show_ms):
    if entries:
        save_json(f"state/{prefix}.json", new_state)
        write_lists(prefix, entries, top_n, per_country, show_ms)
        stats["published"] = min(len(entries), top_n)
        stats["note"] = ""
    else:
        stats["published"] = 0
        stats["note"] = "No working configs this run, previous list kept"
        print(stats["note"])
    stats["updated"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    save_json(f"status/{prefix}.json", stats)
    build_readme()


def build_readme():
    repo = os.environ.get("GITHUB_REPOSITORY", "OWNER/REPO")
    raw = f"https://raw.githubusercontent.com/{repo}/main"
    out = ["# Auto-updated free proxy lists", "",
           "Free public servers: do not use them for banking or private logins.", ""]
    for name in ("hy2", "v2ray"):
        s = load_json(f"status/{name}.json", None)
        if not s:
            continue
        out += [f"## {s.get('title', name)}", "",
                f"- Last update: {s.get('updated', '?')}",
                f"- Candidates: {s.get('candidates', 0)}, tested: {s.get('tested', 0)}, "
                f"working: {s.get('working', 0)} (+{s.get('kept', 0)} kept by grace period)",
                f"- Published in main list: {s.get('published', 0)}"]
        if s.get("note"):
            out.append(f"- Note: {s['note']}")
        out += ["", f"Main link: `{raw}/{name}-working-base64.txt`", ""]
        ccs = []
        if os.path.isdir("by-country"):
            for fn in sorted(os.listdir("by-country")):
                if fn.startswith(name + "-") and fn.endswith("-base64.txt"):
                    ccs.append(fn[len(name) + 1:-len("-base64.txt")])
        if ccs:
            out.append("By country: " + ", ".join(
                f"[{cc}]({raw}/by-country/{name}-{cc}-base64.txt)" for cc in ccs))
            out.append("")
        out += ["| Source | New configs |", "|---|---|"]
        for src in s.get("sources", []):
            n = src.get("new")
            out.append(f"| {src.get('url')} | {'FAILED' if n is None else n} |")
        out.append("")
    with open("README.md", "w") as f:
        f.write("\n".join(out))
