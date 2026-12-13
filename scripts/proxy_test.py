#!/usr/bin/env python3
"""Real tests of proxy links, through Xray-core, in two stages.

For every link an Xray process is started with the link as its only outbound and a local SOCKS inbound; curl then
goes through that inbound.

Stage 1, alive (many servers at a time): every address of REAL_URLS must answer 204 through the server (a portal that
answers 200 to everything does not pass). The time is the real delay. The exit country is read from Cloudflare's
trace through the same tunnel, so a server behind a CDN is put in the country its traffic really leaves from.

Stage 2, speed (few servers at a time, so the test machine's own line is not shared): a 10 MB download for at most
SPEED_TIMEOUT seconds. The speed is the bytes received over the time after the first byte, the whole window counting,
so a server that is fast for the first seconds and then slowed down shows its slow part. It must reach MIN_KBPS; a
failed download is tried once more. The speed stage tests one server per country first, then fills up to the wanted
number from the rest.

Only the standard library is used; xray and curl must be installed (XRAY_BIN names the xray file).

Settings (environment variables, all optional):
  XRAY_BIN               the xray executable                               (xray)
  REAL_URLS              comma-separated addresses, all must answer 204    (gstatic and cloudflare generate_204)
  REAL_TIMEOUT           seconds for one real request                      (8)
  TRACE_URL              address that tells the exit country               (https://www.cloudflare.com/cdn-cgi/trace)
  SPEED_URL              file the speed test downloads                     (speed.cloudflare.com, 10 MB)
  SPEED_TIMEOUT          seconds a speed test may last                     (10)
  MIN_KBPS               least speed, kilobytes a second                   (100)
  PROXY_CONCURRENCY      servers tested at the same time, stage 1          (30)
  SPEED_CONCURRENCY      servers tested at the same time, stage 2          (4)
  PROXY_BUDGET_SECONDS   after this long no new server enters stage 1      (1200)
  SPEED_BUDGET_SECONDS   after this long no new server enters stage 2      (600)
  SPEED_TRIES_PER_COUNTRY  servers tried in one country before giving up   (8)
"""
import asyncio
import base64
import html
import json
import os
import re
import shutil
import tempfile
import time
import urllib.parse
from contextlib import asynccontextmanager
from pathlib import Path

XRAY_BIN = os.environ.get("XRAY_BIN") or shutil.which("xray") or "xray"
# Each address is "url" (must answer 204) or "url|code". They are the places the app really needs through the server:
# Google and Cloudflare, YouTube, the ad network, and the file host the app downloads its configs from.
REAL_URLS = [u.strip() for u in os.environ.get(
    "REAL_URLS",
    "https://www.gstatic.com/generate_204,https://cp.cloudflare.com/generate_204,"
    "https://www.youtube.com/generate_204,"
    "https://acceptable.a-ads.com/2465211/?size=Adaptive|200,"
    "https://raw.githubusercontent.com/XHTray-DB/Pattconf/main/conf2.json|200").split(",") if u.strip()]
REAL_TIMEOUT = int(os.environ.get("REAL_TIMEOUT", "8"))
TRACE_URL = os.environ.get("TRACE_URL", "https://www.cloudflare.com/cdn-cgi/trace")
SPEED_URL = os.environ.get("SPEED_URL", "https://speed.cloudflare.com/__down?bytes=10000000")
SPEED_TIMEOUT = int(os.environ.get("SPEED_TIMEOUT", "12"))
MIN_KBPS = float(os.environ.get("MIN_KBPS", "1500"))
CONCURRENCY = int(os.environ.get("PROXY_CONCURRENCY", "30"))
SPEED_CONCURRENCY = int(os.environ.get("SPEED_CONCURRENCY", "3"))
BUDGET = float(os.environ.get("PROXY_BUDGET_SECONDS", "2400"))
SPEED_BUDGET = float(os.environ.get("SPEED_BUDGET_SECONDS", "5400"))
REAL_ROUNDS = int(os.environ.get("REAL_ROUNDS", "3"))
REAL_MAX_MS = float(os.environ.get("REAL_MAX_MS", "1500"))
REAL_WORST_MS = float(os.environ.get("REAL_WORST_MS", "4000"))
SPEED_RUNS = int(os.environ.get("SPEED_RUNS", "4"))
TRIES_PER_COUNTRY = int(os.environ.get("SPEED_TRIES_PER_COUNTRY", "8"))
BASE_PORT = 21000


def available():
    """True when xray and curl can be run."""
    return bool(shutil.which(XRAY_BIN) or os.path.isfile(XRAY_BIN)) and bool(shutil.which("curl"))


def _b64(text):
    cleaned = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    return base64.b64decode(cleaned).decode("utf-8", errors="replace")


NETWORKS = {
    "tcp": "tcp", "raw": "tcp", "ws": "ws", "grpc": "grpc", "gun": "grpc", "httpupgrade": "httpupgrade",
    "xhttp": "xhttp", "splithttp": "xhttp", "h2": "http", "http": "http", "kcp": "kcp",
}


def _stream(network, security, q):
    """Xray streamSettings for the parameters q (a dict), or None when they use something not handled here."""
    net = NETWORKS.get((network or "tcp").lower())
    if net is None:
        return None
    host = q.get("host") or ""
    path = q.get("path") or "/"
    stream = {"network": net}
    if security == "tls":
        tls = {}
        if q.get("sni") or host:
            tls["serverName"] = q.get("sni") or host
        if q.get("fp"):
            tls["fingerprint"] = q["fp"]
        if q.get("alpn"):
            tls["alpn"] = [a for a in q["alpn"].split(",") if a]
        stream["security"] = "tls"
        stream["tlsSettings"] = tls
    elif security == "reality":
        if not q.get("pbk"):
            return None
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": q.get("sni", ""),
            "fingerprint": q.get("fp") or "chrome",
            "publicKey": q["pbk"],
            "shortId": q.get("sid", ""),
            "spiderX": q.get("spx", ""),
        }
    if net == "ws":
        stream["wsSettings"] = {"path": path, "headers": ({"Host": host} if host else {})}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": q.get("serviceName") or "", "multiMode": q.get("mode") == "multi"}
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": path, "host": host}
    elif net == "xhttp":
        settings = {"path": path, "host": host, "mode": q.get("mode") or "auto"}
        if q.get("extra"):
            try:
                settings["extra"] = json.loads(q["extra"])
            except ValueError:
                return None
        stream["xhttpSettings"] = settings
    elif net == "http":
        stream["httpSettings"] = {"path": path, "host": [h for h in host.split(",") if h]}
    elif net == "kcp":
        stream["kcpSettings"] = {"header": {"type": q.get("headerType") or "none"}, "seed": q.get("seed") or ""}
    elif net == "tcp" and (q.get("headerType") or "").lower() == "http":
        stream["tcpSettings"] = {
            "header": {
                "type": "http",
                "request": {"version": "1.1", "method": "GET", "path": [p for p in path.split(",") if p],
                            "headers": {"Host": [h for h in host.split(",") if h], "Connection": ["keep-alive"]}},
            }
        }
    return stream


def to_outbound(link):
    """The Xray outbound for a link, or None when the link cannot be turned into one."""
    link = html.unescape(link)
    scheme = link.split("://", 1)[0].lower()
    rest = link.split("://", 1)[1] if "://" in link else ""
    try:
        if scheme == "vmess":
            data = json.loads(_b64(re.split(r"[?#]", rest, maxsplit=1)[0]))
            q = {"host": data.get("host") or "", "path": data.get("path") or "/", "sni": data.get("sni") or "",
                 "fp": data.get("fp") or "", "alpn": data.get("alpn") or "", "headerType": data.get("type") or "",
                 "serviceName": data.get("path") or "", "mode": ""}
            stream = _stream(data.get("net") or "tcp", "tls" if str(data.get("tls", "")).lower() == "tls" else "none", q)
            if stream is None:
                return None
            user = {"id": str(data["id"]), "alterId": int(data.get("aid") or 0), "security": data.get("scy") or "auto"}
            settings = {"vnext": [{"address": str(data["add"]).strip(), "port": int(data["port"]), "users": [user]}]}
            return {"protocol": "vmess", "settings": settings, "streamSettings": stream}

        parts = urllib.parse.urlsplit(link)
        q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        if scheme in ("vless", "trojan"):
            if not parts.hostname or not parts.port or not parts.username:
                return None
            default_security = "tls" if scheme == "trojan" else "none"
            security = (q.get("security") or default_security).lower()
            if security not in ("tls", "reality", "none"):
                security = "none"
            stream = _stream(q.get("type") or "tcp", security, q)
            if stream is None:
                return None
            ident = urllib.parse.unquote(parts.username)
            if scheme == "vless":
                user = {"id": ident, "encryption": q.get("encryption") or "none"}
                if q.get("flow"):
                    user["flow"] = q["flow"]
                settings = {"vnext": [{"address": parts.hostname, "port": parts.port, "users": [user]}]}
                return {"protocol": "vless", "settings": settings, "streamSettings": stream}
            settings = {"servers": [{"address": parts.hostname, "port": parts.port, "password": ident}]}
            return {"protocol": "trojan", "settings": settings, "streamSettings": stream}

        if scheme == "ss":
            if q.get("plugin"):
                return None
            body = rest.split("#", 1)[0].split("?", 1)[0]
            if "@" in body:
                userinfo, hostpart = body.rsplit("@", 1)
                userinfo = urllib.parse.unquote(userinfo)
                if ":" not in userinfo:
                    userinfo = _b64(userinfo)
            else:
                decoded = _b64(body)
                userinfo, hostpart = decoded.rsplit("@", 1)
            method, password = userinfo.split(":", 1)
            host = urllib.parse.urlsplit("//" + hostpart.strip("/"))
            if not host.hostname or not host.port:
                return None
            server = {"address": host.hostname, "port": host.port, "method": method, "password": password}
            return {"protocol": "shadowsocks", "settings": {"servers": [server]}}
    except Exception:
        return None
    return None


async def _run(args, timeout):
    """(exit code, output) of a command; (None, '') when it did not finish in time."""
    proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
        return proc.returncode, out.decode("utf-8", errors="replace").strip()
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        await proc.wait()
        return None, ""


async def _port_open(port, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            return True
        except OSError:
            await asyncio.sleep(0.1)
    return False


@asynccontextmanager
async def _xray(link, port, workdir):
    """Starts xray for [link]; yields the curl proxy address, or None when xray did not come up."""
    outbound = to_outbound(link)
    if outbound is None:
        yield None
        return
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": False, "auth": "noauth"}}],
        "outbounds": [outbound],
    }
    path = Path(workdir) / f"{port}.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    proc = await asyncio.create_subprocess_exec(
        XRAY_BIN, "run", "-c", str(path), stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL
    )
    try:
        if not await _port_open(port, 4) or proc.returncode is not None:
            yield None
        else:
            yield f"socks5h://127.0.0.1:{port}"
    finally:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        await proc.wait()
        try:
            path.unlink()
        except OSError:
            pass


async def test_alive(link, port, workdir):
    """{'real_ms', 'country'} when every REAL_URLS address answers 204 through the server, else None. 'country' is
    the exit country from the trace (None when the trace could not be read)."""
    async with _xray(link, port, workdir) as proxy:
        if proxy is None:
            return None
        times = []
        # Every address, every round, must answer with its code: one miss and the server is out.
        for entry in REAL_URLS * REAL_ROUNDS:
            url, _, want = entry.partition("|")
            code, out = await _run(
                ["curl", "-sS", "-A", "Mozilla/5.0", "-o", "/dev/null", "-x", proxy, "-m", str(REAL_TIMEOUT),
                 "-w", "%{http_code} %{time_total}", url],
                REAL_TIMEOUT + 3,
            )
            fields = out.split()
            if code != 0 or len(fields) != 2 or fields[0] != (want or "204"):
                return None
            times.append(float(fields[1]) * 1000)
        country = None
        code, out = await _run(["curl", "-sS", "-x", proxy, "-m", "6", TRACE_URL], 9)
        match = re.search(r"^loc=([A-Z]{2})\s*$", out, re.M) if code == 0 else None
        if match:
            country = match.group(1)
        # Strict: the average, and the worst single request, must both be quick; and the exit country must be readable
        # (a server that hides its exit from Cloudflare's trace is not trusted) and must not be Iran.
        if sum(times) / len(times) > REAL_MAX_MS or max(times) > REAL_WORST_MS:
            return None
        if country is None or country == "IR":
            return None
        return {"real_ms": sum(times) / len(times), "country": country}


async def _download(proxy):
    """Kilobytes a second of one download through the proxy (the time after the first byte counts), 0 on failure."""
    # The exit code is ignored (28 = the time ran out, which is how a slow server ends); the bytes count.
    _, out = await _run(
        ["curl", "-sS", "-o", "/dev/null", "-x", proxy, "-m", str(SPEED_TIMEOUT),
         "-w", "%{size_download} %{time_total} %{time_starttransfer}", SPEED_URL],
        SPEED_TIMEOUT + 3,
    )
    fields = out.split()
    if len(fields) != 3:
        return 0.0
    size, total, first = float(fields[0]), float(fields[1]), float(fields[2])
    if size < 20_000:
        return 0.0
    return size / 1000.0 / max(total - first, 0.2)


async def test_speed(link, port, workdir):
    """{'kbps'}: the MEDIAN of SPEED_RUNS downloads, which must reach MIN_KBPS. The first run is a quick screen: a
    server below MIN_KBPS there is dropped at once. Strict on purpose: one lucky run does not pass a server."""
    async with _xray(link, port, workdir) as proxy:
        if proxy is None:
            return None
        speeds = []
        for run in range(SPEED_RUNS):
            kbps = await _download(proxy)
            if kbps < MIN_KBPS:
                return None
            speeds.append(kbps)
        speeds.sort()
        return {"kbps": speeds[len(speeds) // 2]}


async def run_alive(links):
    """Stage 1 for the links in the given order; a dict link -> result (a dict) or False (failed). A link that was
    not reached before the time budget ended is not in the dict."""
    results = {}
    deadline = time.monotonic() + BUDGET
    ports = asyncio.Queue()
    for index in range(CONCURRENCY):
        ports.put_nowait(BASE_PORT + index)
    workdir = tempfile.mkdtemp(prefix="proxytest-")
    done = 0

    async def one(link):
        nonlocal done
        port = await ports.get()
        try:
            if time.monotonic() > deadline:
                return
            result = await test_alive(link, port, workdir)
            results[link] = result if result is not None else False
        finally:
            ports.put_nowait(port)
            done += 1
            if done % 100 == 0:
                print(f"  alive tests: {done}/{len(links)}, {sum(1 for v in results.values() if v)} passed", flush=True)

    try:
        await asyncio.gather(*(one(link) for link in links))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return results


async def run_speed(live):
    """Stage 2. EVERY live link (best delay first) gets the speed test until the budget ends, so the fastest of all
    can be picked. A dict link -> {'kbps'} of the links that passed."""
    verified = {}
    deadline = time.monotonic() + SPEED_BUDGET
    ports = asyncio.Queue()
    for index in range(SPEED_CONCURRENCY):
        ports.put_nowait(BASE_PORT + 1000 + index)
    workdir = tempfile.mkdtemp(prefix="speedtest-")
    queue = iter(live)

    async def worker():
        for link in queue:
            if time.monotonic() > deadline:
                return
            port = await ports.get()
            try:
                result = await test_speed(link, port, workdir)
            finally:
                ports.put_nowait(port)
            if result:
                verified[link] = result

    try:
        await asyncio.gather(*(worker() for _ in range(SPEED_CONCURRENCY)))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return verified
