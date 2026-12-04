import base64
import json
import os
import random
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

# ======================= تنظیمات =======================
APIS = [
    "https://masque.configwireguard.workers.dev/",
    "https://masque.configwireguard2.workers.dev/",
    "https://masque.configwireguard3.workers.dev/",
    "https://masque.configwireguard4.workers.dev/",
]
PORTS = ["8095", "443", "8443", "4443", "1701", "4500", "500"]

MODES = ["h2", "h3"]            # نسخه‌ها
FAMILIES = ["v4", "v6"]         # نوع آدرس سرور (اگر IPv6 نداری، فقط ["v4"] بگذار)

# تعداد نود برای هر ترکیب (مود × نوع آدرس) در هر منبع
# مجموع = مجموع مقادیر × تعداد مودها × تعداد familyها
NODES_PER_COMBO = {"Direct": 3, "Worker": 3}

# endpointهای ثابت رسمی (از هر گروه یک نود ثابت انتخاب می‌شود، اگر تعداد گروه ≥ ۲ باشد)
FIXED = {
    "v4": ["162.159.198.2", "162.159.199.2"],
    "v6": ["2606:4700:103::2", "2606:4700:104::2"],
}

# لیست SNI سایت (اسم: دامنه)
SNI_OPTIONS = {
    "TGJU": "tgju.org",
    "Cloudflare website": "www.cloudflare.com",
    "Steam repo": "repo.steampowered.com",
    "Activision": "profile.activision.com",
    "Steam store": "store.steampowered.com",
    "Dynu": "dynu.com",
    "Cloudflare speed test": "speed.cloudflare.com",
    "Cloudflare CDN": "cdnjs.cloudflare.com",
    "Cloudflare developers": "cloudflare.dev",
    "Cloudflare research": "research.cloudflare.com",
    "MASQUE default": "consumer-masque.cloudflareclient.com",
    "DeepSeek": "www.deepseek.com",
    "SpeedTest": "www.speedtest.net",
    "ZeroTrust default": "zt-masque.cloudflareclient.com",
    "Microsoft": "www.microsoft.com",
    "Apple": "www.apple.com",
    "Bing": "www.bing.com",
    "Oracle": "www.oracle.com",
    "Moonshot (Kimi)": "www.kimi.ai",
    "University of Macau": "www.um.edu.mo",
    "HKU": "www.hku.hk",
    "NTU Singapore": "www.ntu.edu.sg",
    "Oxford": "www.ox.ac.uk",
    "Harvard": "www.harvard.edu",
    "MIT": "www.mit.edu",
    "Stanford": "www.stanford.edu",
    "CDN": "cdn.jsdelivr.net",
    "VISA China": "www.visa.cn",
    "VISA US": "visa.com",
}
# انتخاب SNI: یک اسم از لیست بالا، یا یک دامنه‌ی دلخواه. با متغیر محیطی MASQUE_SNI هم می‌شود عوضش کرد
# (مثلاً در GitHub Action). مقدار "random" برای هر اجرا یکی را تصادفی برمی‌دارد.
_sni_choice = os.environ.get("MASQUE_SNI", "Cloudflare website")
if _sni_choice.lower() == "random":
    SNI = random.choice(list(SNI_OPTIONS.values()))
else:
    SNI = SNI_OPTIONS.get(_sni_choice, _sni_choice)
OUT_DIR = "output"
DNS = ["1.1.1.1", "8.8.8.8"]
TRACE_URL = "https://cloudflare.com/cdn-cgi/trace"


# ======================= توابع کمکی =======================
def pem_body(s):
    return re.sub(r"-----[^-]+-----|\s", "", s or "")


def enc(s):
    # معادل encodeURIComponent در جاوااسکریپت
    return urllib.parse.quote(str(s), safe="!~*'()")


def valid_key(cfg):
    return isinstance(cfg, dict) and all(cfg.get(f) for f in ("private_key", "endpoint_pub_key", "ipv4"))


def tunnel_addresses(k):
    address = [k["ipv4"].split("/")[0] + "/32"]
    if k.get("ipv6"):
        address.append(k["ipv6"].split("/")[0] + "/128")
    return address


def rand_ip(family):
    if family == "v4":
        return f"162.159.198.{random.randint(1, 254)}"
    groups = [f"{random.randint(0, 65535):x}" for _ in range(4)]
    return ":".join(["2606", "4700", "103", "0"] + groups)


def pick_nodes(family, n):
    used, nodes = set(), []

    def add(ip):
        port = random.choice(PORTS)
        if (ip, port) in used:
            return False
        used.add((ip, port))
        nodes.append((ip, port))
        return True

    if n >= 2:                               # یک نود ثابت رسمی
        while not add(random.choice(FIXED[family])):
            pass
    while len(nodes) < n:                    # بقیه از رنج تصادفی
        add(rand_ip(family))
    return nodes


# ======================= منبع ۱: مستقیم از کلودفلر (با usque) =======================
def register_direct():
    exe = os.environ.get("USQUE_BIN") or shutil.which("usque")
    if not exe and Path("bin/usque").exists():
        exe = "bin/usque"
    if not exe:
        print("[direct] usque not found, skipping")
        return None
    exe = str(Path(exe).resolve())
    with tempfile.TemporaryDirectory() as d:
        cfg_path = Path(d) / "config.json"
        try:
            # "y" برای پذیرش شرایط استفاده، اگر ابزار سؤالی بپرسد
            subprocess.run([exe, "-c", str(cfg_path), "register"], input="y\n", text=True,
                           capture_output=True, timeout=120, check=True, cwd=d)
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            if not valid_key(cfg):
                raise ValueError("config.json lacks required fields")
            print("[direct] registered OK")
            return cfg
        except subprocess.CalledProcessError as e:
            print("[direct] failed:", ((e.stderr or "") + (e.stdout or ""))[-300:])
        except Exception as e:
            print(f"[direct] failed: {e}")
    return None


# ======================= منبع ۲: Worker =======================
def get_key_worker():
    for url in APIS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.loads(r.read().decode())
            cfg = data["content"] if isinstance(data.get("content"), dict) and data["content"].get("private_key") else data
            if not valid_key(cfg):
                raise ValueError("response lacks required fields")
            print(f"[worker] OK from {url}")
            return cfg
        except Exception as e:
            print(f"[worker] {url} failed: {e}")
            time.sleep(2)
    return None


# ======================= ساخت لیست نودها: منبع × مود × نوع آدرس =======================
def build_entries(sources):
    entries = []
    for src, k in sources:
        n = NODES_PER_COMBO.get(src, 3)
        for mode in MODES:
            for fam in FAMILIES:
                for ip, port in pick_nodes(fam, n):
                    entries.append({"k": k, "src": src, "mode": mode, "fam": fam, "ip": ip, "port": port})
    return entries


def esni(e):
    return e.get("sni", SNI)


def skip_mask(fn):
    """نودهای Fragment (finalmask) فقط مخصوص هسته‌ی Xray هستند؛ بقیه‌ی کلاینت‌ها آن‌ها را نمی‌گیرند."""
    def wrapper(entries, *a, **kw):
        return fn([e for e in entries if not e.get("mask")], *a, **kw)
    wrapper.__name__ = fn.__name__
    return wrapper


def label(e):
    mid = e["sni_name"] if "sni_name" in e else e["src"]
    return f"{e['mode'].upper()} | {mid} | {e['ip']} | {e['port']}" + (" | Mask" if e.get("mask") else "")


def stream_settings(e):
    k = e["k"]
    ss = {
        "method": "masque",
        "masqueSettings": {"warp": {
            "privateKey": k["private_key"].strip(),
            "publicKey": pem_body(k["endpoint_pub_key"]),
            "address": tunnel_addresses(k),
        }},
        "security": "tls",
        "tlsSettings": {"serverName": esni(e), "alpn": [e["mode"]]},
    }
    if e.get("mask"):                       # Fragment masking (فقط H2 / TCP)
        ss["finalmask"] = {"tcp": [{"type": "fragment", "settings": {
            "packets": "tlshello", "lengths": ["100-200"], "delays": ["10-20"]}}]}
    return ss



NOTES = [
    "Keep your client and its core up to date; some versions may not support MASQUE",
    "Use MASQUE with official endpoints only",
    "For technical research only. Delete the config after 24 hours",
]


# ======================= Xray (v2rayN / OneXray / PattN) =======================
def build_xray(entries, meta="v2rayN | OneXray | PattN"):
    outbounds = [{
        "protocol": "masque",
        "settings": {"address": e["ip"], "port": int(e["port"]), "remoteDNS": DNS},
        "streamSettings": stream_settings(e),
        "tag": label(e),
    } for e in entries]
    return json.dumps({"_" + meta: NOTES, "log": {"loglevel": "warning"}, "outbounds": outbounds}, indent=2)


# ======================= Mobile (PingNG / v2rayNG / Happ / Streisand) =======================
def build_xray_mobile(entries, meta="v2rayNG | Happ | PattNG"):
    items = []
    for e in entries:
        items.append({
            "_" + meta: NOTES,
            "log": {"loglevel": "warning"},
            "dns": {
                "hosts": {
                    "one.one.one.one": ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
                    "dns.google": ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
                    "cloudflare-dns.com": ["104.16.249.249", "104.16.248.249", "2606:4700::6810:f8f9", "2606:4700::6810:f9f9"],
                    "dns.cloudflare.com": ["162.159.61.8", "172.64.41.8", "2a06:98c1:52::8", "2803:f800:53::8"],
                    "dns.quad9.net": ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
                    "engage.cloudflareclient.com": ["162.159.192.1", "2606:4700:d0::a29f:c001"],
                },
                "servers": [
                    {"address": "localhost", "domains": ["geosite:category-ir", "domain:ir"],
                     "skipFallback": True, "tag": "direct-dns"},
                    "https://cloudflare-dns.com/dns-query",
                    "https://dns.google/dns-query",
                    "8.8.8.8",
                ],
                "tag": "dns-module",
            },
            "inbounds": [{
                "tag": "socks",
                "port": 10808,
                "listen": "127.0.0.1",      # اگر اتصال برقرار نشد برای تست "0.0.0.0" بگذار
                "protocol": "mixed",
                "sniffing": {"enabled": False, "destOverride": ["http", "tls"], "routeOnly": False},
                "settings": {"auth": "noauth", "udp": True, "allowTransparent": False},
            }],
            "outbounds": [
                {
                    "protocol": "masque",
                    "settings": {"address": e["ip"], "port": int(e["port"]), "remoteDNS": DNS},
                    "streamSettings": stream_settings(e),
                    "tag": "proxy",
                },
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ],
            "routing": {
                "domainStrategy": "AsIs",
                "rules": [
                    {"type": "field", "outboundTag": "proxy", "domain": ["domain:googleapis.cn", "domain:gstatic.com"]},
                    {"type": "field", "port": "443", "network": "udp", "outboundTag": "block"},
                    {"type": "field", "outboundTag": "direct", "ip": ["geoip:private"]},
                    {"type": "field", "outboundTag": "direct", "domain": ["geosite:private"]},
                    {"type": "field", "outboundTag": "direct", "domain": ["domain:ir", "geosite:category-ir"]},
                    {"type": "field", "outboundTag": "direct", "ip": ["geoip:ir"]},
                    {"type": "field", "inboundTag": ["direct-dns"], "outboundTag": "direct"},
                    {"type": "field", "inboundTag": ["dns-module"], "outboundTag": "proxy"},
                ],
            },
            "metrics": {"listen": "127.0.0.1:10812"},
            "policy": {"system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
            "stats": {},
            "remarks": label(e) + " | MASQUE Nav",
        })
    return json.dumps(items, indent=2)


# ======================= Clash (Mihomo) =======================
CLASH_TEMPLATE = """# Generated - __STAMP__
# Needs a Mihomo core with MASQUE support (keep the core up to date)

mode: rule
allow-lan: true
mixed-port: 7890
bind-address: '*'
ipv6: __IPV6__
unified-delay: true
tcp-concurrent: true
log-level: info
global-ua: clash.meta

geodata-mode: true
geox-url:
  geoip: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat"
  geosite: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat"
geo-auto-update: true
geo-update-interval: 24

profile:
  store-selected: true
  store-fake-ip: true

sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]

dns:
  enable: true
  ipv6: __IPV6__
  listen: 0.0.0.0:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - geosite:private
    - geosite:category-ir
    - "*.lan"
    - "*.local"
    - "*.arpa"
    - localhost
  use-hosts: true
  respect-rules: true
  default-nameserver:
    - 1.1.1.1
    - 8.8.8.8
  nameserver:
    - https://cloudflare-dns.com/dns-query
    - https://dns.google/dns-query
  nameserver-policy:
    "geosite:category-ir":
      - system
    "geosite:geolocation-!cn":
      - https://cloudflare-dns.com/dns-query#proxy=Proxy-Select
      - https://dns.google/dns-query#proxy=Proxy-Select
  proxy-server-nameserver:
    - system
    - 1.1.1.1

proxy-groups:
  - name: Proxy-Select
    type: select
    proxies: [Endpoint-Auto, Endpoint-Manual, Endpoint-Failover, DIRECT]
  - name: Endpoint-Auto
    type: url-test
    url: __TRACE__
    interval: 300
    tolerance: 30
    proxies: __NAMES__
  - name: Endpoint-Failover
    type: fallback
    url: __TRACE__
    interval: 300
    proxies: __NAMES__
  - name: Endpoint-Manual
    type: select
    proxies: __NAMES__

rules:
  - GEOSITE,private,DIRECT
  - GEOIP,private,DIRECT,no-resolve
  - GEOSITE,category-ir,DIRECT
  - GEOIP,IR,DIRECT,no-resolve
  - MATCH,Proxy-Select

proxies:
__PROXIES__
"""


@skip_mask
def build_clash(entries):
    names, blocks = [], []
    for e in entries:
        k = e["k"]
        v4 = k["ipv4"].split("/")[0]
        v6 = (k.get("ipv6") or "").split("/")[0]
        name = label(e)
        names.append(name)
        lines = [
            f'  - name: "{name}"',
            "    type: masque",
            f'    server: "{e["ip"]}"',
            f"    port: {e['port']}",
            f'    private-key: "{k["private_key"].strip()}"',
            f'    public-key: "{pem_body(k["endpoint_pub_key"])}"',
            f"    ip: {v4}",
        ]
        if v6:
            lines.append(f"    ipv6: {v6}")
        lines += [
            "    uri: https://cloudflareaccess.com",
            "    mtu: 1280",
            "    udp: true",
            "    remote-dns-resolve: true",
            "    congestion-controller: bbr",
            f"    dns: [ {', '.join(DNS)} ]",
            f"    sni: {esni(e)}",
        ]
        if e["mode"] == "h2":
            lines.append("    network: h2")
        blocks.append("\n".join(lines))
    has_v6 = any(e["fam"] == "v6" for e in entries)
    stamp = datetime.now(timezone.utc).strftime("%Y/%m/%d %H:%M:%S UTC")
    return (CLASH_TEMPLATE
            .replace("__STAMP__", stamp)
            .replace("__IPV6__", "true" if has_v6 else "false")
            .replace("__TRACE__", TRACE_URL)
            .replace("__NAMES__", json.dumps(names))
            .replace("__PROXIES__", "\n\n".join(blocks)))


# ======================= MahsaNG (masque:// links) =======================
@skip_mask
def build_mahsa_links(entries):
    first_dns = DNS[0] if DNS else "1.1.1.1"
    links = []
    for e in entries:
        k = e["k"]
        host = f"[{e['ip']}]" if ":" in e["ip"] else e["ip"]
        q = [
            ("transport", e["mode"]),
            ("address", ",".join(tunnel_addresses(k))),
            ("mtu", "1280"),
            ("remoteDNS", first_dns),
            ("sni", esni(e)),
            ("insecure", "1"),
            ("keepalive", "5"),
        ]
        query = "&".join(f"{a}={enc(b)}" for a, b in q)
        links.append(f"masque://{enc(pem_body(k['private_key']))}@{host}:{e['port']}?{query}#{enc(label(e) + ' | MASQUE Nav')}")
    return "\n".join(links)


# ======================= Throne (sing-box) =======================
@skip_mask
def build_throne(entries):
    endpoints, tags = [], []
    for e in entries:
        k = e["k"]
        tag = label(e)
        tags.append(tag)
        endpoints.append({
            "type": "masque",
            "tag": tag,
            "server": e["ip"],
            "server_port": int(e["port"]),
            "private_key": k["private_key"].strip(),
            "peer_public_key": pem_body(k["endpoint_pub_key"]),
            "mtu": 1280,
            "address": tunnel_addresses(k),
            "tls": {"enabled": True, "server_name": esni(e)},
        })
    cfg = {
        "Throne": NOTES,
        "log": {"level": "info"},
        "dns": {
            "servers": [
                {"tag": "dns-remote", "type": "udp", "server": DNS[0], "detour": "proxy"},
                {"tag": "dns-local", "type": "local"},
            ],
            "final": "dns-remote",
        },
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "selector", "tag": "proxy", "outbounds": tags, "default": tags[0]},
        ],
        "endpoints": endpoints,
        "route": {
            "rules": [
                {"action": "sniff"},
                {"action": "hijack-dns", "protocol": "dns"},
                {"action": "route", "ip_is_private": True, "outbound": "direct"},
            ],
            "final": "proxy",
            "default_domain_resolver": "dns-local",
        },
    }
    return json.dumps(cfg, indent=2)


# ======================= Hiddify (sing-box JSON) =======================
@skip_mask
def build_hiddify(entries):
    outbounds = [{"type": "direct", "tag": "direct"}]
    for e in entries:
        k = e["k"]
        ep = f"[{e['ip']}]:{e['port']}" if ":" in e["ip"] else f"{e['ip']}:{e['port']}"
        v4 = ep if e["fam"] == "v4" else ""
        v6 = ep if e["fam"] == "v6" else ""
        device = {
            "private_key": k["private_key"].strip(),
            "endpoint_public_key": pem_body(k["endpoint_pub_key"]),
            "ipv4": k["ipv4"].split("/")[0],
            "ipv6": (k.get("ipv6") or "").split("/")[0],
            "endpoint_v4": v4, "endpoint_v6": v6,
            "endpoint_h2_v4": v4, "endpoint_h2_v6": v6,
        }
        for f in ("id", "license"):
            if k.get(f):
                device[f] = k[f]
        outbounds.append({
            "type": "masque",
            "tag": label(e),
            "vhttp": "auto",                 # H3 + H2 با fallback خودکار
            "server_name": esni(e),
            "use_ipv6": e["fam"] == "v6",
            "device": device,
        })
    cfg = {"_Hiddify_Singbox": NOTES + ["Works only with the latest Hiddify (newer than v5.5.5)"],
           "log": {"level": "info"}, "outbounds": outbounds}
    return "# profile-title: MASQUE-To-Hiddify\n" + json.dumps(cfg, indent=2)


# ======================= Karing (ulink://) =======================
@skip_mask
def build_karing(entries):
    items = []
    for e in entries:
        k = e["k"]
        items.append({
            "server": e["ip"], "server_port": int(e["port"]), "tag": label(e),
            "type": "masque", "address": e["ip"], "port": int(e["port"]),
            "system": False, "allowed_ips": [],
            "use_http2": e["mode"] == "h2", "use_l4_proxy": False, "use_ipv6": e["fam"] == "v6",
            "profile": {
                "private_key": k["private_key"].strip(),
                "public_key": pem_body(k["endpoint_pub_key"]),
                "ipv4_address": k["ipv4"].split("/")[0] + "/32",
                "ipv6_address": (k["ipv6"].split("/")[0] + "/128") if k.get("ipv6") else "",
            },
            "mtu": 1280,
            "tls": {"server_name": esni(e), "insecure": True, "cipher_suites": [], "curve_preferences": []},
        })
    raw = json.dumps(items, separators=(",", ":")).encode()
    content = base64.b64encode(raw).decode()
    return f"ulink://install/?content={content}&format=json#{enc('MASQUE Nav')}"


# ======================= Shadowrocket (masque://) =======================
@skip_mask
def build_shadowrocket(entries):
    links = []
    for e in entries:
        k = e["k"]
        host = f"[{e['ip']}]" if ":" in e["ip"] else e["ip"]
        q = [
            ("publicKey", pem_body(k["endpoint_pub_key"])),
            ("privateKey", pem_body(k["private_key"])),
            ("ip", k["ipv4"].split("/")[0]),
            ("dns", ",".join(DNS)),
            ("sni", esni(e)),
        ]
        query = "&".join(f"{a}={enc(b)}" for a, b in q)
        if e["mode"] == "h2":
            query += "&h2=1"
        links.append(f"masque://{host}:{e['port']}?{query}#{enc(label(e))}")
    return "\n".join(links)


# ======================= V2Box (masque://) =======================
@skip_mask
def build_v2box(entries):
    links = []
    for e in entries:
        k = e["k"]
        host = f"[{e['ip']}]" if ":" in e["ip"] else e["ip"]
        q = [
            ("insecure", "0"),
            ("publickey", pem_body(k["endpoint_pub_key"])),
            ("security", "tls"),
            ("alpn", e["mode"]),
            ("type", "masque"),
            ("sni", esni(e)),
            ("allowInsecure", "0"),
            ("dns", DNS[0]),
            ("address", ",".join(tunnel_addresses(k))),
        ]
        query = "&".join(f"{a}={enc(b)}" for a, b in q)
        links.append(f"masque://{enc(pem_body(k['private_key']))}@{host}:{e['port']}?{query}#{enc(label(e))}")
    return "\n".join(links)


# ======================= V2: به‌ازای هر SNI یک نود H2 و یک نود H3 (فقط IPv4) =======================
def build_entries_v2(sources):
    entries, seen = [], set()
    for i, (sni_name, domain) in enumerate(SNI_OPTIONS.items()):
        src, k = sources[i % len(sources)]          # منبع‌ها به‌صورت چرخشی
        for mode in MODES:
            while True:
                ip, port = pick_nodes("v4", 1)[0]
                if (ip, port) not in seen:
                    seen.add((ip, port))
                    break
            e = {"k": k, "src": src, "mode": mode, "fam": "v4", "ip": ip, "port": port,
                 "sni": domain, "sni_name": sni_name, "mask": False}
            entries.append(e)
            if mode == "h2":                        # نسخه‌ی Fragment (فقط برای Xray)
                entries.append({**e, "mask": True})
    return entries


# ======================= خروجی: برای هر پلتفرم و هر کلاینت یک فایل جدا =======================
# (پوشه، نام فایل، تابع سازنده، توضیح ورود به برنامه)
PLATFORMS = {
    "windows": [
        ("v2rayN_OneXray_PattN.json", lambda E: build_xray(E, "v2rayN | OneXray | PattN"), "v2rayN / OneXray / PattN", "Import from file / clipboard (custom Xray config)"),
        ("Throne.json", build_throne, "Throne", "Profiles > Add profile from file (sing-box)"),
        ("Hiddify.json", build_hiddify, "Hiddify", "Add profile > import from file/clipboard"),
        ("Karing.txt", build_karing, "Karing", "Copy the ulink:// line and paste in Karing (add from clipboard)"),
        ("Clash_WhiteDNS.yaml", build_clash, "Clash / WhiteDNS", "Import YAML as local profile (Mihomo core)"),
    ],
    "android": [
        ("v2rayNG_Happ_PattNG.json", lambda E: build_xray_mobile(E, "v2rayNG | Happ | PattNG"), "v2rayNG / Happ / PattNG", "Import config from clipboard / file"),
        ("MahsaNG.txt", build_mahsa_links, "MahsaNG", "Copy the masque:// links and import from clipboard"),
        ("Throne.json", build_throne, "Throne", "Profiles > Add profile from file (sing-box)"),
        ("Hiddify.json", build_hiddify, "Hiddify", "Add profile > import from file/clipboard"),
        ("Karing.txt", build_karing, "Karing", "Copy the ulink:// line and paste in Karing"),
        ("Clash_WhiteDNS.yaml", build_clash, "Clash / WhiteDNS", "Import YAML as local profile (Mihomo core)"),
    ],
    "ios": [
        ("Streisand.json", lambda E: build_xray_mobile(E, "Streisand"), "Streisand", "Add from clipboard / file"),
        ("Shadowrocket.txt", build_shadowrocket, "Shadowrocket", "Copy the masque:// links, Shadowrocket detects clipboard"),
        ("V2Box.txt", build_v2box, "V2Box", "Copy the masque:// links, import from clipboard"),
        ("Hiddify.json", build_hiddify, "Hiddify", "Add profile > import from file/clipboard"),
        ("Karing.txt", build_karing, "Karing", "Copy the ulink:// line and paste in Karing"),
        ("Clash.yaml", build_clash, "Clash", "Import YAML as local profile (Mihomo core)"),
    ],
}


def write_outputs(entries, out):
    if out.exists():
        shutil.rmtree(out)                      # فایل‌های قدیمی نمانند
    readme = ["# MASQUE configs", "",
              f"Generated: {datetime.now(timezone.utc).strftime('%Y/%m/%d %H:%M:%S UTC')}", ""]
    cache = {}                                  # هر فرمت فقط یک‌بار ساخته می‌شود
    for platform, clients in PLATFORMS.items():
        (out / platform).mkdir(parents=True, exist_ok=True)
        readme += [f"## {platform.capitalize()}", "", "| File | Client | How to import |", "|---|---|---|"]
        for fname, builder, client, how in clients:
            key = (builder.__name__, client if builder.__name__ == "<lambda>" else "")
            if key not in cache:
                cache[key] = builder(entries)
            (out / platform / fname).write_text(cache[key], encoding="utf-8")
            readme.append(f"| `{platform}/{fname}` | {client} | {how} |")
        readme.append("")
    (out / "README.md").write_text("\n".join(readme), encoding="utf-8")


# ======================= اجرای اصلی =======================
def main():
    sources = []
    direct = register_direct()
    if direct:
        sources.append(("Direct", direct))
    time.sleep(2)
    worker = get_key_worker()
    if worker:
        sources.append(("Worker", worker))
    if not sources:
        raise SystemExit("no key source worked")

    entries = build_entries(sources)
    write_outputs(entries, Path(OUT_DIR))
    entries_v2 = build_entries_v2(sources)
    write_outputs(entries_v2, Path(OUT_DIR) / "v2")

    # خلاصه‌ی ترکیب‌ها در لاگ (بدون هیچ کلیدی)
    summary = Counter((e["src"], e["mode"].upper(), e["fam"]) for e in entries)
    for (src, mode, fam), n in sorted(summary.items()):
        print(f"  {src:7} {mode} {fam}: {n}")
    print(f"v2 nodes: {len(entries_v2)} ({sum(1 for e in entries_v2 if e['mask'])} with fragment mask)")
    print(f"total nodes: {len(entries)} | sources: {[s for s, _ in sources]}")


if __name__ == "__main__":
    main()
