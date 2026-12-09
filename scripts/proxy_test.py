#!/usr/bin/env python3
"""Real tests of proxy links, through Xray-core: a request and a download through the server of each link.

For every link an Xray process is started with the link as its only outbound and a local SOCKS inbound; curl then
goes through that inbound:
  1. the real test: a small request (generate_204). It must be answered; its time is the real delay.
  2. the speed test: a download of SPEED_URL for at most SPEED_TIMEOUT seconds. Its speed must be at least MIN_MBPS.
     A server that is fast for the first seconds and then slowed down shows its slow part, since the whole window counts.
Only the standard library is used; xray and curl must be installed (XRAY_BIN names the xray file).

Settings (environment variables, all optional):
  XRAY_BIN               the xray executable                               (xray)
  REAL_URL               address of the real test                          (https://www.gstatic.com/generate_204)
  REAL_TIMEOUT           seconds for the real test                         (8)
  SPEED_URL              file the speed test downloads                     (speed.cloudflare.com, 5 MB)
  SPEED_TIMEOUT          seconds the speed test may last                   (8)
  MIN_MBPS               least speed, megabits a second                    (2)
  PROXY_CONCURRENCY      servers tested at the same time                   (30)
  PROXY_BUDGET_SECONDS   after this long no new server is started         (1200)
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
from pathlib import Path

XRAY_BIN = os.environ.get("XRAY_BIN") or shutil.which("xray") or "xray"
REAL_URL = os.environ.get("REAL_URL", "https://www.gstatic.com/generate_204")
REAL_TIMEOUT = int(os.environ.get("REAL_TIMEOUT", "8"))
SPEED_URL = os.environ.get("SPEED_URL", "https://speed.cloudflare.com/__down?bytes=5000000")
SPEED_TIMEOUT = int(os.environ.get("SPEED_TIMEOUT", "8"))
MIN_MBPS = float(os.environ.get("MIN_MBPS", "2"))
CONCURRENCY = int(os.environ.get("PROXY_CONCURRENCY", "30"))
BUDGET = float(os.environ.get("PROXY_BUDGET_SECONDS", "1200"))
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


async def test_link(link, port, workdir):
    """{'real_ms', 'mbps', 'score'} when the server passes both tests, else None."""
    outbound = to_outbound(link)
    if outbound is None:
        return None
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
            return None
        proxy = f"socks5h://127.0.0.1:{port}"
        code, out = await _run(
            ["curl", "-sS", "-o", "/dev/null", "-x", proxy, "-m", str(REAL_TIMEOUT), "-w", "%{http_code} %{time_total}", REAL_URL],
            REAL_TIMEOUT + 3,
        )
        fields = out.split()
        if code != 0 or len(fields) != 2 or fields[0] not in ("200", "204"):
            return None
        real_ms = float(fields[1]) * 1000
        # The speed test: the exit code is ignored (28 = the time ran out, which is how a slow server ends), the bytes count.
        _, out = await _run(
            ["curl", "-sS", "-o", "/dev/null", "-x", proxy, "-m", str(SPEED_TIMEOUT), "-w", "%{size_download} %{time_total}", SPEED_URL],
            SPEED_TIMEOUT + 3,
        )
        fields = out.split()
        if len(fields) != 2:
            return None
        size, seconds = float(fields[0]), max(float(fields[1]), 0.001)
        if size < 50_000:
            return None
        mbps = size * 8 / 1e6 / seconds
        if mbps < MIN_MBPS:
            return None
        # The same score the app uses: the delay plus the time a 1.5 MB page takes at this speed. Lower is better.
        return {"real_ms": real_ms, "mbps": mbps, "score": real_ms + min(12_000.0, 12_000.0 / mbps)}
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


async def run_all(links):
    """Tests the links in the given order; a dict link -> result (a dict) or False (failed). A link that was not
    reached before the time budget ended is not in the dict."""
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
            result = await test_link(link, port, workdir)
            results[link] = result if result is not None else False
        finally:
            ports.put_nowait(port)
            done += 1
            if done % 100 == 0:
                print(f"  proxy tests: {done}/{len(links)}, {sum(1 for v in results.values() if v)} passed", flush=True)

    try:
        await asyncio.gather(*(one(link) for link in links))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return results
