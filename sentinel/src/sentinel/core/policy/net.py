"""Destination and path rules (EGRESS_SECURITY_MODEL.md)."""
import fnmatch
import ipaddress
import re
import socket
from urllib.parse import unquote, urlsplit

METADATA = {ipaddress.ip_address(x) for x in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200")}
PRIVATE = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
NAT64 = ipaddress.ip_network("64:ff9b::/96")


class OutOfScope(Exception):
    code = "SCOPE_VIOLATION"


def address_class(text: str) -> str:
    """'public', 'private', 'loopback' or 'forbidden'. Embedded IPv4 addresses are unpacked."""
    ip = ipaddress.ip_address(text)
    if ip.version == 6:
        inner = ip.ipv4_mapped or ip.sixtofour
        if inner is None and ip in NAT64:
            inner = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            return address_class(str(inner))
    if ip in METADATA or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return "forbidden"
    if ip.is_loopback:
        return "loopback"
    if any(ip.version == n.version and ip in n for n in PRIVATE):
        return "private"
    return "public" if ip.is_global else "forbidden"


def origin_of(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    host = (p.hostname or "").rstrip(".")
    if p.scheme not in ("http", "https") or not host or "@" in p.netloc or "%" in host:
        raise OutOfScope("unsupported URL")
    if re.fullmatch(r"(0x[0-9a-f]+|[0-9.]+)", host):
        try:
            if str(ipaddress.IPv4Address(host)) != host:
                raise OutOfScope("non-canonical address")
        except ValueError:
            raise OutOfScope("non-canonical address") from None
    host = host.encode("idna").decode() if ":" not in host else host
    return p.scheme, host, p.port or (443 if p.scheme == "https" else 80)


def origin_text(scheme: str, host: str, port: int) -> str:
    return f"{scheme}://{f'[{host}]' if ':' in host else host}:{port}"


def resolve(url: str) -> dict:
    scheme, host, port = origin_of(url)
    try:
        found = sorted({i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except OSError:
        raise OutOfScope("host does not resolve") from None
    classes = {address_class(a) for a in found}
    if len(classes) != 1 or "forbidden" in classes:
        raise OutOfScope("forbidden or mixed destination addresses")
    return {"origin": origin_text(scheme, host, port), "addresses": found, "address_class": classes.pop()}


def path_is_canonical(target: str) -> bool:
    path = target.split("?", 1)[0]
    if not path.startswith("/") or "\\" in target or "#" in target or any(ord(c) < 33 or ord(c) > 126 for c in target):
        return False
    lowered = path.lower()
    if "//" in path or any(x in lowered for x in ("%2f", "%5c", "%2e", "%25", "%00", ";")):
        return False
    return not any(s in (".", "..") for s in unquote(path).split("/"))


def excluded(target: str, patterns: list[str]) -> bool:
    path = unquote(target.split("?", 1)[0]).lower().rstrip("/") or "/"
    for pattern in patterns:
        p = pattern.lower().rstrip("/") or "/"
        if fnmatch.fnmatchcase(path, p) or path.startswith(p + "/"):
            return True
    return False
