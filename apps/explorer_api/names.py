import ipaddress
import re

from fastapi import HTTPException


def canonical_name(value: str, *, public: bool = False) -> str:
    if value == ".":
        return value
    try:
        fqdn = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise HTTPException(422, "Invalid DNS name") from exc
    if len(fqdn) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                  for label in fqdn.split(".")):
        raise HTTPException(422, "Enter a DNS name, not a URL, IP address or endpoint")
    try:
        ipaddress.ip_address(fqdn)
    except ValueError:
        pass
    else:
        raise HTTPException(422, "IP literals are not accepted")
    if public and (fqdn.isdigit() or any(fqdn == s or fqdn.endswith("." + s) for s in (
        "localhost", "local", "onion", "invalid", "test", "internal", "home.arpa", "example", "alt",
    ))):
        raise HTTPException(422, "Only public DNS names can be discovered")
    return fqdn + "."
