#!/usr/bin/env python3
# 按「出口 IP」检测 VPN Gate 落地：mihomo 逐个连节点取出口，再查纯净度与机器人流量占比
import json, os, re, subprocess, time, urllib.request, concurrent.futures as cf
import yaml

SUB = os.environ["SUB_URL"]
UA = {"User-Agent": "Mozilla/5.0"}
KEEP = {"JP", "KR", "US", "CA"}
BOT_MAX, SCAM_MAX = 20.0, 25

def get(url, timeout=20, headers=UA, proxy=None):
    h = [urllib.request.ProxyHandler({})]
    op = urllib.request.build_opener(*h)
    return op.open(urllib.request.Request(url, headers=headers), timeout=timeout).read()

raw = json.loads(get(SUB + ("&" if "?" in SUB else "?") + "raw=landing", 60))
items = [x for x in raw.get("nodes", []) if x.get("yaml")]
print("candidates", len(items))
proxies = []
for i, x in enumerate(items):
    p = yaml.safe_load(x["yaml"])
    if isinstance(p, list): p = p[0]
    p.pop("dialer-proxy", None)
    p["name"] = f"n{i}"; p.setdefault("username", "vpn"); p.setdefault("password", "vpn")
    proxies.append(p)
cfg = {"mode": "rule", "log-level": "warning", "ipv6": False, "proxies": proxies,
       "listeners": [{"name": f"l{i}", "type": "socks", "port": 21000 + i, "listen": "127.0.0.1", "udp": False, "proxy": f"n{i}"} for i in range(len(proxies))],
       "rules": ["MATCH,DIRECT"]}
yaml.safe_dump(cfg, open("m.yaml", "w"), allow_unicode=True)
os.makedirs("md", exist_ok=True)
mh = subprocess.Popen(["./mihomo", "-d", "md", "-f", "m.yaml"])
time.sleep(4)

def exit_ip(i):
    for _ in range(2):
        try:
            r = subprocess.run(["curl", "-s", "--max-time", "45", "-x", f"socks5h://127.0.0.1:{21000+i}", "https://api.ipify.org"], capture_output=True, text=True)
            ip = r.stdout.strip()
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip): return ip
        except Exception: pass
    return None

with cf.ThreadPoolExecutor(12) as ex: exits = list(ex.map(exit_ip, range(len(items))))
mh.terminate()

def judge(ip):
    why = []
    try:
        a = json.loads(get(f"http://ip-api.com/json/{ip}?fields=countryCode,isp,hosting,proxy"))
        if a.get("hosting") or a.get("proxy"): why.append("ip-api")
        if a.get("countryCode") not in KEEP: why.append("cc:" + str(a.get("countryCode")))
    except Exception: why.append("ip-api?")
    try:
        m = re.search(r'"score"\s*:\s*"(\d+)"', get(f"https://scamalytics.com/ip/{ip}").decode("utf-8", "ignore"))
        if not m or int(m.group(1)) > SCAM_MAX: why.append("scam:" + (m.group(1) if m else "?"))
    except Exception: why.append("scam?")
    bot = None
    try:
        d = json.loads(get(f"https://ip.net.coffee/api/ipv2/lookup/{ip}"))
        if d.get("is_proxy") or d.get("is_vpn") or d.get("is_tor") or d.get("is_datacenter"): why.append("nc-flag")
        r = json.loads(get(f"https://ip.net.coffee/api/ipv2/radar/{d.get('asn')}"))
        h = float(r["human"])
        if d.get("is_tor"): h *= 0.4
        elif d.get("is_proxy") or d.get("is_vpn"): h *= 0.6
        if d.get("is_abuser"): h -= 5
        bot = round(100 - max(1, min(99, h)), 1)
        if bot > BOT_MAX: why.append(f"bot:{bot}")
    except Exception: why.append("nc?")
    return why, bot

ok, report = [], []
for x, ip in zip(items, exits):
    n = x["node"]
    if not ip:
        report.append({"server": n.get("host"), "port": n.get("port"), "exit": None, "why": ["no-exit"]}); continue
    why, bot = judge(ip)
    report.append({"server": n.get("host"), "port": n.get("port"), "exit": ip, "bot": bot, "why": why})
    if not why: ok.append({"node": n, "exit": ip, "bot": bot})
json.dump({"at": int(time.time() * 1000), "nodes": ok}, open("landing.json", "w"), ensure_ascii=False)
json.dump({"at": int(time.time() * 1000), "report": report}, open("report.json", "w"), ensure_ascii=False, indent=1)
print(json.dumps(report, ensure_ascii=False, indent=1)); print("ok", len(ok))
