#!/usr/bin/env python3
"""Loopback networking helpers for the benchmark scripts."""

import http.client
import socket
import sys
import urllib.parse

try:
    from .bench_common import usage_error
except ImportError:
    from bench_common import usage_error


def allocate_ports(count, forbidden=(), attempts=1):
    forbidden_set = set(forbidden)
    sockets = []
    ports = []
    try:
        for _ in range(count):
            matched = False
            tries = 0
            while tries < attempts:
                tries += 1
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sock.bind(("127.0.0.1", 0))
                except OSError as exc:
                    sock.close()
                    raise SystemExit(
                        f"could not bind loopback port: {exc}"
                    ) from exc
                port = sock.getsockname()[1]
                if port in forbidden_set or port in ports:
                    sock.close()
                    continue
                sockets.append(sock)
                ports.append(port)
                matched = True
                break
            if not matched:
                raise SystemExit(
                    f"could not allocate {count} free ports on 127.0.0.1 "
                    f"after {attempts} attempts"
                )
        return ports
    finally:
        for sock in sockets:
            sock.close()


def tcp_probe(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)
    try:
        sock.connect((host, int(port)))
    except OSError:
        raise SystemExit(1)
    finally:
        sock.close()


def http_get(url, destination):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise SystemExit(f"unsupported URL scheme: {parsed.scheme}")
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    connection_cls = (
        http.client.HTTPSConnection
        if parsed.scheme == "https"
        else http.client.HTTPConnection
    )
    conn = connection_cls(host, port, timeout=5.0)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        data = response.read()
        status = response.status
    except (OSError, http.client.HTTPException) as exc:
        raise SystemExit(f"HTTP request failed: {exc}") from exc
    finally:
        conn.close()
    if status != 200:
        raise SystemExit(f"unexpected HTTP status {status}")
    with open(destination, "wb") as handle:
        handle.write(data)


def parse_forbidden(value):
    ports = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            usage_error("--forbid must be a comma-separated list of ports")
        try:
            ports.append(int(item))
        except ValueError:
            usage_error(f"invalid forbidden port: {item}")
    return ports


def cmd_alloc_ports(args):
    if not args:
        usage_error(
            "net_tools.py alloc-ports COUNT [--forbid P1,P2] [--attempts N]"
        )
    try:
        count = int(args[0])
    except ValueError:
        usage_error(f"invalid port count: {args[0]}")
    if count <= 0:
        usage_error("port count must be positive")
    forbidden = []
    attempts = 1
    index = 1
    while index < len(args):
        option = args[index]
        if option == "--forbid":
            if index + 1 >= len(args):
                usage_error("--forbid requires a comma-separated list of ports")
            forbidden.extend(parse_forbidden(args[index + 1]))
            index += 2
        elif option == "--attempts":
            if index + 1 >= len(args):
                usage_error("--attempts requires a positive integer")
            try:
                attempts = int(args[index + 1])
            except ValueError:
                usage_error(f"invalid attempts value: {args[index + 1]}")
            if attempts <= 0:
                usage_error("--attempts must be positive")
            index += 2
        else:
            usage_error(f"unknown argument: {option}")
    ports = allocate_ports(count, forbidden=forbidden, attempts=attempts)
    print(" ".join(str(port) for port in ports))


def cmd_tcp_probe(args):
    if len(args) != 2:
        usage_error("expected HOST PORT")
    tcp_probe(args[0], args[1])


def cmd_http_get(args):
    if len(args) != 2:
        usage_error("expected URL DESTINATION")
    http_get(args[0], args[1])


COMMANDS = {
    "alloc-ports": cmd_alloc_ports,
    "tcp-probe": cmd_tcp_probe,
    "http-get": cmd_http_get,
}


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in COMMANDS:
        usage_error("expected subcommand: alloc-ports | tcp-probe | http-get")
    COMMANDS[args[0]](args[1:])


if __name__ == "__main__":
    main()
