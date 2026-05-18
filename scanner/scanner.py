#!/usr/bin/env python3
"""
scanner.py — websocket-fronted nmap runner for pplc.cz

Listens on 127.0.0.1:8765. Authenticates clients with a shared secret
passed via the first websocket message, then runs bounded nmap scans
and streams output back over the same connection.

Designed for low memory: single asyncio process, no extra dependencies
beyond the `websockets` package.

Wire protocol (JSON, one message per line):

  C -> S  {"type":"auth", "token":"..."}
  S -> C  {"type":"auth_ok"}                   on success
  S -> C  {"type":"error", "msg":"..."}        on failure (then connection closes)

  C -> S  {"type":"scan",
           "target":"hostname-or-ip",
           "ports":"22,80,443,8000-8100",      optional, default common
           "intensity":"light"|"normal"|"deep" optional, default "normal"
          }
  S -> C  {"type":"started", "scan_id":"...", "resolved":"..."}
  S -> C  {"type":"log", "msg":"..."}          live nmap stderr lines
  S -> C  {"type":"port", "data":{...}}        each discovered open port
  S -> C  {"type":"summary", "data":{...}}     final structured summary
  S -> C  {"type":"done"}                      scan completed cleanly
  S -> C  {"type":"error", "msg":"..."}        any error during scan

  C -> S  {"type":"cancel"}                    abort in-progress scan

Heartbeats keep Cloudflare from idling the connection: server sends
{"type":"ping"} every 25 seconds.
"""

import asyncio
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import websockets

# ---------------------------------------------------------------------------
# Config — tweak via environment, set in systemd EnvironmentFile
# ---------------------------------------------------------------------------
HOST              = os.environ.get("SCANNER_HOST", "127.0.0.1")
PORT              = int(os.environ.get("SCANNER_PORT", "8765"))
SECRET            = os.environ["SCANNER_SECRET"]              # required
MAX_CONCURRENT    = int(os.environ.get("SCANNER_MAX_CONCURRENT", "2"))
MAX_SCAN_SECONDS  = int(os.environ.get("SCANNER_MAX_SECONDS", "300"))
MAX_PORTS         = int(os.environ.get("SCANNER_MAX_PORTS", "1000"))
HEARTBEAT_SECS    = 25

# Targets we refuse to scan. Stops your VPS being used as a NAT-piercer
# into internal networks (cloud metadata, RFC1918, loopback, etc.).
DENY_NETS = [
    ipaddress.ip_network(n) for n in [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",  # link-local + AWS/GCP metadata
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",     # multicast
        "240.0.0.0/4",     # reserved
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ]
]

# Pre-defined port profiles
PORT_PROFILES = {
    "common":  "21,22,23,25,53,80,110,143,443,445,587,993,995,1433,3306,3389,5432,5900,6379,8080,8443",
    "top100":  "--top-ports 100",
    "top1000": "--top-ports 1000",
}

# nmap argument profiles for "intensity"
NMAP_PROFILES = {
    # version detection + safe scripts, ssl-cert and banner
    "light":  ["-sT", "-Pn", "-sV", "--version-intensity", "2",
               "--script", "ssl-cert,banner", "--max-rate", "300"],
    "normal": ["-sT", "-Pn", "-sV", "--version-intensity", "5",
               "--script", "ssl-cert,banner,http-title", "--max-rate", "500"],
    "deep":   ["-sT", "-Pn", "-sV", "--version-intensity", "9",
               "-sC", "--max-rate", "200"],
}

# ---------------------------------------------------------------------------
# Concurrency gate
# ---------------------------------------------------------------------------
scan_semaphore = asyncio.Semaphore(MAX_CONCURRENT)
active_count = 0
active_lock = asyncio.Lock()

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-\.]{0,253}[a-zA-Z0-9])?$")
PORTSPEC_RE = re.compile(r"^[\d,\-]+$")

def resolve_and_validate(target: str) -> str:
    """Resolve a hostname/IP to an address, validate not blocked. Returns IP string."""
    target = target.strip()
    if not target:
        raise ValueError("empty target")
    if len(target) > 253:
        raise ValueError("target too long")

    # Try to parse as IP first
    try:
        ip = ipaddress.ip_address(target)
        addr = str(ip)
    except ValueError:
        # Treat as hostname — strict charset
        if not HOSTNAME_RE.match(target):
            raise ValueError("invalid hostname format")
        try:
            # AI_ADDRCONFIG: only return v4 if we have v4, v6 if v6
            info = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
            if not info:
                raise ValueError("DNS resolution returned nothing")
            addr = info[0][4][0]
            ip = ipaddress.ip_address(addr)
        except (socket.gaierror, ValueError) as e:
            raise ValueError(f"DNS lookup failed: {e}")

    # Denylist check
    for net in DENY_NETS:
        if ip.version == net.version and ip in net:
            raise ValueError(f"target {addr} is in a blocked range ({net})")
    return addr


def validate_ports(spec: str) -> str:
    """Validate port spec like '22,80,8000-8100'. Returns the spec unchanged."""
    spec = spec.strip()
    if not spec:
        raise ValueError("empty port spec")
    if len(spec) > 200:
        raise ValueError("port spec too long")
    if not PORTSPEC_RE.match(spec):
        raise ValueError("port spec contains invalid characters")

    total = 0
    for part in spec.split(","):
        if "-" in part:
            try:
                lo, hi = part.split("-", 1)
                lo, hi = int(lo), int(hi)
            except ValueError:
                raise ValueError(f"bad range: {part}")
            if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
                raise ValueError(f"port range out of bounds: {part}")
            total += hi - lo + 1
        else:
            try:
                p = int(part)
            except ValueError:
                raise ValueError(f"bad port: {part}")
            if not (1 <= p <= 65535):
                raise ValueError(f"port out of bounds: {part}")
            total += 1
        if total > MAX_PORTS:
            raise ValueError(f"too many ports (cap {MAX_PORTS})")
    return spec


# ---------------------------------------------------------------------------
# nmap runner
# ---------------------------------------------------------------------------
def parse_nmap_xml(xml_str: str) -> dict:
    """Parse nmap XML output into a compact summary dict."""
    out = {"hosts": [], "scan_args": "", "duration": None}
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return out

    out["scan_args"] = root.get("args", "")
    runstats = root.find("runstats")
    if runstats is not None:
        finished = runstats.find("finished")
        if finished is not None:
            out["duration"] = float(finished.get("elapsed", 0))

    for host in root.findall("host"):
        h = {"addresses": [], "hostnames": [], "ports": []}
        for addr in host.findall("address"):
            h["addresses"].append({"addr": addr.get("addr"), "type": addr.get("addrtype")})
        for hn in host.findall("hostnames/hostname"):
            h["hostnames"].append(hn.get("name"))

        for port in host.findall("ports/port"):
            p = {
                "port":     int(port.get("portid")),
                "proto":    port.get("protocol"),
                "state":    None,
                "service":  None,
                "product":  None,
                "version":  None,
                "extrainfo": None,
                "banner":   None,
                "tls":      None,
                "scripts":  {},
            }
            st = port.find("state")
            if st is not None:
                p["state"] = st.get("state")
            svc = port.find("service")
            if svc is not None:
                p["service"]   = svc.get("name")
                p["product"]   = svc.get("product")
                p["version"]   = svc.get("version")
                p["extrainfo"] = svc.get("extrainfo")
            for script in port.findall("script"):
                sid = script.get("id")
                sout = script.get("output", "")
                p["scripts"][sid] = sout
                if sid == "banner":
                    p["banner"] = sout
                elif sid == "ssl-cert":
                    p["tls"] = parse_ssl_cert(script, sout)
            h["ports"].append(p)

        out["hosts"].append(h)
    return out


def parse_ssl_cert(script_elem, raw_output: str) -> dict:
    """Pull useful bits out of the nmap ssl-cert script element."""
    tls = {"raw": raw_output, "subject": None, "issuer": None,
           "not_before": None, "not_after": None, "sig_algo": None,
           "pubkey": None, "sans": []}
    for tbl in script_elem.findall("table"):
        key = tbl.get("key")
        if key in ("subject", "issuer"):
            parts = {e.get("key"): e.text for e in tbl.findall("elem")}
            tls[key] = parts
        elif key == "validity":
            for e in tbl.findall("elem"):
                ek = e.get("key")
                if   ek == "notBefore": tls["not_before"] = e.text
                elif ek == "notAfter":  tls["not_after"]  = e.text
        elif key == "pubkey":
            tls["pubkey"] = {e.get("key"): e.text for e in tbl.findall("elem")}
        elif key == "extensions":
            for ext in tbl.findall("table"):
                name_el = ext.find("elem[@key='name']")
                val_el  = ext.find("elem[@key='value']")
                if name_el is not None and name_el.text == "X509v3 Subject Alternative Name" and val_el is not None:
                    # value is "DNS:foo, DNS:bar"
                    tls["sans"] = [s.strip() for s in (val_el.text or "").split(",")]
    for e in script_elem.findall("elem"):
        if e.get("key") == "sig_algo":
            tls["sig_algo"] = e.text
    return tls


async def stream_nmap(ws, target_ip: str, port_spec: str, intensity: str):
    """Run nmap as a subprocess, stream stderr lines, parse final XML."""
    args = ["nmap"]
    args += NMAP_PROFILES[intensity]
    args += ["-p", port_spec, "-oX", "-", "--stats-every", "5s", "-v"]
    args += [target_ip]

    await ws.send(json.dumps({
        "type": "started",
        "scan_id": secrets.token_hex(6),
        "resolved": target_ip,
        "cmdline": " ".join(shlex.quote(a) for a in args),
    }))

    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    stdout_chunks = []

    async def pump_stderr():
        assert proc.stderr is not None
        async for raw in proc.stderr:
            line = raw.decode("utf-8", errors="replace").rstrip()
            if line:
                try:
                    await ws.send(json.dumps({"type": "log", "msg": line}))
                except websockets.ConnectionClosed:
                    return

    async def pump_stdout():
        assert proc.stdout is not None
        async for raw in proc.stdout:
            stdout_chunks.append(raw)

    async def watchdog():
        try:
            await asyncio.wait_for(proc.wait(), timeout=MAX_SCAN_SECONDS)
        except asyncio.TimeoutError:
            try:
                proc.terminate()
                await asyncio.sleep(2)
                if proc.returncode is None:
                    proc.kill()
            except ProcessLookupError:
                pass
            await ws.send(json.dumps({
                "type": "error",
                "msg":  f"scan timed out after {MAX_SCAN_SECONDS}s — killed",
            }))

    await asyncio.gather(pump_stderr(), pump_stdout(), watchdog())

    xml_bytes = b"".join(stdout_chunks)
    summary = parse_nmap_xml(xml_bytes.decode("utf-8", errors="replace"))

    # Emit each open port as a separate message for live UI rendering
    for host in summary["hosts"]:
        for p in host["ports"]:
            if p["state"] == "open":
                await ws.send(json.dumps({"type": "port", "data": p}))

    await ws.send(json.dumps({"type": "summary", "data": summary}))
    await ws.send(json.dumps({"type": "done"}))


# ---------------------------------------------------------------------------
# Connection handler
# ---------------------------------------------------------------------------
async def heartbeat(ws):
    while True:
        await asyncio.sleep(HEARTBEAT_SECS)
        try:
            await ws.send(json.dumps({"type": "ping", "t": int(time.time())}))
        except websockets.ConnectionClosed:
            return


async def handle(ws):
    global active_count
    peer = ws.remote_address
    log_prefix = f"[{peer[0]}:{peer[1]}]"
    print(f"{log_prefix} connected", flush=True)

    hb_task = None
    try:
        # Step 1: auth — must be first message, 5 second timeout
        try:
            raw = await asyncio.wait_for(ws.recv(), timeout=5.0)
        except asyncio.TimeoutError:
            await ws.send(json.dumps({"type": "error", "msg": "auth timeout"}))
            return
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            await ws.send(json.dumps({"type": "error", "msg": "malformed auth"}))
            return
        if msg.get("type") != "auth" or not isinstance(msg.get("token"), str):
            await ws.send(json.dumps({"type": "error", "msg": "auth required"}))
            return
        if not secrets.compare_digest(msg["token"], SECRET):
            print(f"{log_prefix} bad token", flush=True)
            await ws.send(json.dumps({"type": "error", "msg": "invalid token"}))
            await asyncio.sleep(1)  # delay to slow brute force
            return
        await ws.send(json.dumps({"type": "auth_ok"}))
        print(f"{log_prefix} authed", flush=True)

        hb_task = asyncio.create_task(heartbeat(ws))

        # Step 2: scan loop
        async for raw in ws:
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                await ws.send(json.dumps({"type": "error", "msg": "invalid json"}))
                continue

            mtype = msg.get("type")
            if mtype == "scan":
                try:
                    target_ip = resolve_and_validate(msg.get("target", ""))
                    port_input = msg.get("ports", "common")
                    if port_input in PORT_PROFILES:
                        # only "common" is a literal port list; top100/top1000 use nmap flags
                        if port_input == "common":
                            port_spec = PORT_PROFILES["common"]
                            port_spec = validate_ports(port_spec)
                        else:
                            await ws.send(json.dumps({
                                "type": "error",
                                "msg": "top-N profiles not yet wired; pass an explicit port spec",
                            }))
                            continue
                    else:
                        port_spec = validate_ports(port_input)

                    intensity = msg.get("intensity", "normal")
                    if intensity not in NMAP_PROFILES:
                        await ws.send(json.dumps({"type": "error", "msg": "bad intensity"}))
                        continue
                except ValueError as e:
                    await ws.send(json.dumps({"type": "error", "msg": str(e)}))
                    continue

                # Acquire concurrency slot
                if scan_semaphore.locked():
                    await ws.send(json.dumps({"type": "log", "msg": "waiting for slot…"}))
                async with scan_semaphore:
                    async with active_lock:
                        active_count += 1
                        slot = active_count
                    print(f"{log_prefix} scan target={target_ip} ports={port_spec} intensity={intensity} active={slot}", flush=True)
                    try:
                        await stream_nmap(ws, target_ip, port_spec, intensity)
                    except websockets.ConnectionClosed:
                        print(f"{log_prefix} client gone during scan", flush=True)
                        return
                    except Exception as e:
                        await ws.send(json.dumps({"type": "error", "msg": f"scan failed: {e!r}"}))
                    finally:
                        async with active_lock:
                            active_count -= 1
            elif mtype == "cancel":
                # cancel handling is implicit in the per-scan watchdog; future improvement
                await ws.send(json.dumps({"type": "log", "msg": "cancel not yet supported; close the connection instead"}))
            else:
                await ws.send(json.dumps({"type": "error", "msg": f"unknown message type: {mtype}"}))

    except websockets.ConnectionClosed:
        pass
    finally:
        if hb_task:
            hb_task.cancel()
        print(f"{log_prefix} disconnected", flush=True)


async def main():
    print(f"scanner.py listening on {HOST}:{PORT}", flush=True)
    async with websockets.serve(
        handle, HOST, PORT,
        max_size=2**16,           # 64K message cap — we don't accept big payloads
        ping_interval=20,
        ping_timeout=20,
    ):
        await asyncio.Future()  # run forever


if __name__ == "__main__":
    if "SCANNER_SECRET" not in os.environ:
        print("ERROR: SCANNER_SECRET environment variable is required", file=sys.stderr)
        sys.exit(1)
    asyncio.run(main())
