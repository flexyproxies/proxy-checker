#!/usr/bin/env python3
"""Check HTTP and SOCKS5 proxies: working or not, exit IP, country and speed.

Python 3.9 or newer, no packages needed. https://github.com/FlexyProxies/proxy-checker
"""
from __future__ import annotations

import argparse
import base64
import csv
import http.client
import json
import re
import socket
import ssl
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Optional
from urllib.parse import unquote, urlsplit

__version__ = "1.0.0"
DEFAULT_URL = "https://ipinfo.io/json"
FIELDS = ["proxy", "ok", "protocol", "ip", "country", "city", "org", "ms", "error"]


class ProxyError(Exception):
    """The proxy refused or broke the connection."""


@dataclass(frozen=True)
class Proxy:
    host: str
    port: int
    user: str = ""
    password: str = ""
    scheme: str = ""  # "http", "socks5" or "" for automatic

    @property
    def label(self) -> str:
        """Address without username and password, safe to print."""
        return f"{self.host}:{self.port}"


@dataclass
class Result:
    proxy: str
    ok: bool = False
    protocol: str = ""
    ip: str = ""
    country: str = ""
    city: str = ""
    org: str = ""
    ms: Optional[int] = None
    error: str = ""


def _port(text: str) -> int:
    if not text.isascii() or not text.isdigit() or not 1 <= int(text) <= 65535:
        raise ValueError("invalid port")
    return int(text)


def parse_proxy(line: str) -> Proxy:
    """Accepts host:port, host:port:user:pass, user:pass@host:port and URLs."""
    text = line.strip()
    scheme = ""
    match = re.match(r"^([a-z0-9]+)://", text, re.I)
    if match:
        scheme = {"http": "http", "socks5": "socks5", "socks5h": "socks5"}.get(match[1].lower(), "?")
        if scheme == "?":
            raise ValueError("unsupported protocol")
        text = text[match.end():].rstrip("/")
    parts = text.split(":", 3)
    # host:port:user:pass comes first, because the password may contain "@"
    listed = not match and len(parts) == 4 and parts[1].isascii() and parts[1].isdigit()
    if "@" in text and not listed:
        login, address = text.rsplit("@", 1)
        user, _, password = login.partition(":")
        host, _, port = address.rpartition(":")
        if match:  # URLs carry encoded characters
            user, password = unquote(user), unquote(password)
    else:
        if len(parts) not in (2, 4):
            raise ValueError("expected host:port or host:port:user:pass")
        host, port = parts[0], parts[1]
        user, password = (parts[2], parts[3]) if len(parts) == 4 else ("", "")
    if not host or re.search(r"\s", host):
        raise ValueError("invalid host")
    return Proxy(host, _port(port), user, password, scheme)


def _read_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ProxyError("connection closed by proxy")
        data += chunk
    return data


def _connect_http(sock: socket.socket, proxy: Proxy, host: str, port: int) -> None:
    request = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
    if proxy.user:
        token = base64.b64encode(f"{proxy.user}:{proxy.password}".encode()).decode()
        request += f"Proxy-Authorization: Basic {token}\r\n"
    sock.sendall((request + "\r\n").encode())
    head = b""
    while b"\r\n\r\n" not in head:  # byte by byte, so nothing after the header is lost
        head += _read_exact(sock, 1)
        if len(head) > 16384:
            raise ProxyError("not an HTTP proxy")
    match = re.match(rb"HTTP/1\.[01] (\d{3})", head)
    if not match:
        raise ProxyError("not an HTTP proxy")
    status = int(match[1])
    if status == 407:
        raise ProxyError("wrong username or password")
    if status != 200:
        raise ProxyError(f"proxy answered {status}")


SOCKS_ERRORS = {
    1: "general failure", 2: "not allowed", 3: "network unreachable", 4: "host unreachable",
    5: "connection refused", 6: "TTL expired", 7: "command not supported", 8: "address not supported",
}


def _connect_socks5(sock: socket.socket, proxy: Proxy, host: str, port: int) -> None:
    sock.sendall(b"\x05\x02\x00\x02" if proxy.user else b"\x05\x01\x00")
    version, method = _read_exact(sock, 2)
    if version != 5:
        raise ProxyError("not a SOCKS5 proxy")
    if method == 2 and proxy.user:
        user, password = proxy.user.encode(), proxy.password.encode()
        if len(user) > 255 or len(password) > 255:
            raise ProxyError("username or password too long for SOCKS5")
        sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
        if _read_exact(sock, 2)[1] != 0:
            raise ProxyError("wrong username or password")
    elif method != 0:
        raise ProxyError("proxy needs a username and password")
    name = host.encode("idna")
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", port))
    _, reply, _, kind = _read_exact(sock, 4)
    if reply != 0:
        raise ProxyError("SOCKS5: " + SOCKS_ERRORS.get(reply, f"error {reply}"))
    size = {1: 4, 4: 16}.get(kind)
    _read_exact(sock, (size if size else _read_exact(sock, 1)[0]) + 2)


def fetch(proxy: Proxy, scheme: str, url: str, timeout: float) -> str:
    """GET url through the proxy and return the body."""
    target = urlsplit(url)
    tls = target.scheme == "https"
    host, port = target.hostname or "", target.port or (443 if tls else 80)
    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    try:
        (_connect_socks5 if scheme == "socks5" else _connect_http)(sock, proxy, host, port)
        if tls:
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
        connection.sock = sock
        path = (target.path or "/") + (f"?{target.query}" if target.query else "")
        connection.request("GET", path, headers={
            "User-Agent": f"proxy-checker/{__version__}", "Accept": "application/json", "Connection": "close"})
        response = connection.getresponse()
        body = response.read(65536).decode("utf-8", "replace")
        if response.status != 200:
            raise ProxyError(f"test page answered {response.status}")
        return body
    finally:
        sock.close()


def _describe(error: Exception) -> str:
    if isinstance(error, ProxyError):
        return str(error)
    if isinstance(error, socket.gaierror):
        return "host not found"
    if isinstance(error, TimeoutError):  # socket.timeout is the same class since 3.10
        return "timeout"
    if isinstance(error, socket.timeout):
        return "timeout"
    if isinstance(error, ConnectionRefusedError):
        return "connection refused"
    if isinstance(error, ssl.SSLError):
        return "TLS error"
    return type(error).__name__


def check(proxy: Proxy, url: str = DEFAULT_URL, timeout: float = 15) -> Result:
    result = Result(proxy.label)
    if proxy.scheme:
        schemes = [proxy.scheme]
    else:
        schemes = ["socks5", "http"] if proxy.port == 1080 else ["http", "socks5"]
    errors = []
    for scheme in schemes:
        started = time.perf_counter()
        try:
            body = fetch(proxy, scheme, url, timeout)
        except (ProxyError, OSError, http.client.HTTPException, UnicodeError) as error:
            errors.append(_describe(error))
            # A second protocol cannot help when the address or the login is wrong.
            if errors[-1] in ("host not found", "connection refused", "wrong username or password"):
                break
            continue
        result.ok, result.protocol = True, scheme
        result.ms = round((time.perf_counter() - started) * 1000)
        try:
            data = json.loads(body)
            if not isinstance(data, dict):
                raise ValueError
            for field in ("ip", "country", "city", "org"):
                setattr(result, field, str(data.get(field) or ""))
        except ValueError:
            result.ip = body.strip()[:45]
        return result
    result.error = errors[-1] if errors[-1] == "wrong username or password" else errors[0]
    return result


def _table(results: list[Result]) -> str:
    rows = [["PROXY", "STATUS", "TYPE", "EXIT IP", "LOCATION", "TIME"]]
    for r in results:
        place = ", ".join(x for x in (r.city, r.country) if x)
        rows.append([r.proxy, "ok" if r.ok else "failed", r.protocol or "-", r.ip or "-",
                     place if r.ok else r.error, f"{r.ms} ms" if r.ms is not None else "-"])
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="proxy_checker", description="Check HTTP and SOCKS5 proxies.")
    parser.add_argument("proxies", nargs="*", help="host:port, host:port:user:pass or a proxy URL")
    parser.add_argument("-f", "--file", help="text file with one proxy per line, - for standard input")
    parser.add_argument("-t", "--timeout", type=float, default=15, help="seconds per step (default 15)")
    parser.add_argument("-w", "--workers", type=int, default=10, help="checks at the same time (default 10)")
    parser.add_argument("-o", "--output", choices=["table", "json", "csv"], default="table")
    parser.add_argument("--url", default=DEFAULT_URL, help="test page (default %(default)s)")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    if args.timeout <= 0 or args.workers < 1:
        parser.error("timeout and workers must be positive")
    if urlsplit(args.url).scheme not in ("http", "https"):
        parser.error("--url must start with http:// or https://")

    lines = list(args.proxies)
    if args.file:
        try:
            if args.file == "-":
                lines += sys.stdin.read().splitlines()
            else:
                with open(args.file, encoding="utf-8-sig") as handle:
                    lines += handle.read().splitlines()
        except OSError as error:
            parser.error(f"cannot read {args.file}: {error.strerror}")
    lines = [x.strip() for x in lines if x.strip() and not x.lstrip().startswith("#")]
    if not lines:
        parser.error("no proxies given")

    def run(item: tuple[int, str]) -> Result:
        try:
            proxy = parse_proxy(item[1])
        except ValueError as error:
            # The line may hold a password, so it is not printed.
            return Result(f"entry {item[0]}", error=str(error))
        return check(proxy, args.url, args.timeout)

    with ThreadPoolExecutor(args.workers) as pool:
        results = list(pool.map(run, enumerate(lines, 1)))

    if args.output == "json":
        print(json.dumps([asdict(r) for r in results], indent=2, ensure_ascii=False))
    elif args.output == "csv":
        writer = csv.DictWriter(sys.stdout, FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(asdict(r) for r in results)
    else:
        print(_table(results))
        print(f"\n{sum(r.ok for r in results)} of {len(results)} working")
    return 0 if all(r.ok for r in results) else 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
