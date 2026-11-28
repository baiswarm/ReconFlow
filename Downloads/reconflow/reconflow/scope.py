"""Target validation and scope checks.

A host is in scope only if it is the target domain itself or one of its subdomains.
"""

from __future__ import annotations

import ipaddress
import re

# One DNS label: letters, digits and hyphens, not starting or ending with a hyphen.
LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
BLOCKED_SUFFIXES = ("localhost", "local", "internal", "invalid")


class ScopeError(ValueError):
    """Raised when a target is not a valid, scannable domain name."""


class AuthorizationError(PermissionError):
    """Raised when a mode that contacts the target is used without --authorized."""


def require_authorization(mode: str, authorized: bool) -> None:
    """Passive mode never contacts the target; the other modes need explicit authorization."""
    if mode != "passive" and not authorized:
        raise AuthorizationError(
            f"{mode.capitalize()} mode contacts the target and requires the --authorized flag. "
            "Only use it on domains you own or have written permission to test."
        )


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_target(target: str) -> str:
    """Turn user input like 'https://WWW.Example.com/path' into 'www.example.com'.

    Raises ScopeError if the result is not a valid public domain name.
    """
    if not target or not target.strip():
        raise ScopeError("Target is empty. Provide a domain such as example.com.")

    value = target.strip().lower()
    value = re.sub(r"^[a-z]+://", "", value)       # remove scheme
    value = value.split("/")[0].split("?")[0]       # remove path / query
    if "@" in value:
        raise ScopeError("Target must not contain credentials ('user@host').")
    value = value.split(":")[0].rstrip(".")         # remove port and trailing dot

    if _is_ip_address(value):
        raise ScopeError("IP addresses are not accepted. Provide a domain name you are authorized to test.")
    if "*" in value:
        raise ScopeError("Wildcards are not accepted. Provide the base domain, e.g. example.com.")

    labels = value.split(".")
    if len(labels) < 2:
        raise ScopeError(f"'{target}' is not a fully qualified domain (expected something like example.com).")
    if len(value) > 253 or not all(LABEL_RE.match(label) for label in labels):
        raise ScopeError(f"'{target}' is not a valid domain name.")
    if labels[-1].isdigit():
        raise ScopeError(f"'{target}' is not a valid domain name (top-level domain cannot be numeric).")
    if labels[-1] in BLOCKED_SUFFIXES:
        raise ScopeError(f"'{target}' uses a reserved/internal suffix and cannot be scanned.")
    return value


def is_in_scope(host: str, target: str) -> bool:
    """True if host is the target itself or a subdomain of it."""
    host = host.strip().lower().rstrip(".")
    target = target.strip().lower().rstrip(".")
    return host == target or host.endswith("." + target)


def split_by_scope(hosts: list[str], target: str) -> tuple[list[str], list[str]]:
    """Return (in_scope, out_of_scope), each de-duplicated and in original order."""
    in_scope, out_of_scope = [], []
    for host in hosts:
        clean = host.strip().lower().rstrip(".")
        if not clean:
            continue
        bucket = in_scope if is_in_scope(clean, target) else out_of_scope
        if clean not in bucket:
            bucket.append(clean)
    return in_scope, out_of_scope
