"""Host normalization and target-scope matching shared by parser and web UI."""

import ipaddress
import re


def _port_number(value: str):
    if not value or len(value) > 5 or not value.isascii() or not value.isdigit():
        return None
    port = int(value)
    return port if 0 <= port <= 65535 else None


def canonicalize_host(host: str) -> str:
    """Normalize DNS case, a final DNS dot, numeric ports, and IPv6 spelling.

    Ports remain part of host identity because origin-form requests do not always
    provide enough information to infer a default scheme port safely.
    """
    if not isinstance(host, str):
        return ""
    value = host.strip().casefold()
    if not value:
        return ""

    if value.startswith("["):
        closing = value.find("]")
        if closing < 0:
            return value
        try:
            address = ipaddress.ip_address(value[1:closing])
        except ValueError:
            return value
        suffix = value[closing + 1:]
        if suffix:
            if not suffix.startswith(":") or _port_number(suffix[1:]) is None:
                return value
            suffix = f":{_port_number(suffix[1:])}"
        return f"[{address.compressed}]{suffix}"

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        address = None
    if address is not None:
        # A bare IPv6 literal and its bracketed authority form share one key.
        return f"[{address.compressed}]" if address.version == 6 else address.compressed

    hostname = value
    port_suffix = ""
    if value.count(":") == 1:
        possible_hostname, raw_port = value.rsplit(":", 1)
        port = _port_number(raw_port)
        if port is not None:
            hostname = possible_hostname
            port_suffix = f":{port}"
    if hostname.endswith("."):
        hostname = hostname[:-1]
    return hostname + port_suffix


def split_host_port(host: str) -> tuple[str, str | None, bool]:
    """Return canonical hostname, explicit port, and whether it is an IP."""
    value = canonicalize_host(host)
    if value.startswith("["):
        closing = value.find("]")
        if closing >= 0:
            suffix = value[closing + 1:]
            return value[:closing + 1], suffix[1:] if suffix else None, True
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        address = None
    if address is not None:
        return value, None, True
    if value.count(":") == 1:
        hostname, raw_port = value.rsplit(":", 1)
        if _port_number(raw_port) is not None:
            return hostname, raw_port, False
    return value, None, False


def host_matches_selection(
    host: str, selected_hosts: list[str] | set[str], include_subdomains: bool = False
) -> bool:
    """Match selected authorities exactly, optionally including DNS subdomains.

    Subdomain matching keeps an explicitly selected port. A selection without a
    port does not silently include requests recorded with a port, and IPs remain
    exact even when subdomain mode is enabled.
    """
    candidate = canonicalize_host(host)
    if not candidate:
        return False
    selected = {canonicalize_host(item) for item in selected_hosts}
    if candidate in selected:
        return True
    if not include_subdomains:
        return False

    candidate_name, candidate_port, candidate_is_ip = split_host_port(candidate)
    if candidate_is_ip:
        return False
    for selected_host in selected:
        selected_name, selected_port, selected_is_ip = split_host_port(selected_host)
        if selected_is_ip or selected_port != candidate_port:
            continue
        if candidate_name.endswith("." + selected_name):
            return True
    return False


def selection_pattern(host: str, include_subdomains: bool = False) -> str:
    """Describe a selected authority as a whole-host regex for the manifest."""
    value = canonicalize_host(host)
    hostname, port, is_ip = split_host_port(value)
    if include_subdomains and not is_ip:
        prefix = r"(?:[^.]+\.)*"
        suffix = f":{re.escape(port)}" if port is not None else ""
        return prefix + re.escape(hostname) + suffix + r"\Z"
    return re.escape(value) + r"\Z"
