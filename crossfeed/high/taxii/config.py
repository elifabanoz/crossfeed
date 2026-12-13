"""TAXII server configuration and credentials.

The server is read-only and never listens on all interfaces: the high side's diode interface
must not answer anything, so a wildcard address is refused, and an address other than
loopback needs TLS. Credentials are stored as hashes only: scrypt for passwords (HTTP Basic),
SHA-256 for bearer tokens, which are random and long enough not to need a slow hash.
``crossfeed taxii-credential`` prints both forms.
"""

import base64
import binascii
import hashlib
import hmac
import ipaddress
import re
import secrets
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from crossfeed.errors import CrossfeedError

API_ROOT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
NAME = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
SCRYPT = re.compile(r"^scrypt\$(\d+)\$(\d+)\$(\d+)\$([0-9a-f]{32})\$([0-9a-f]{64})$")
TOKEN_HASH = re.compile(r"^[0-9a-f]{64}$")
MAX_PAGE_SIZE = 10_000


class TaxiiConfigError(CrossfeedError):
    pass


@dataclass(frozen=True)
class TaxiiConfig:
    index: Path
    allow_list: Path | None = None
    bind: str = "127.0.0.1"
    port: int = 9443
    title: str = "crossfeed"
    description: str = "Threat intelligence received through a one-way link"
    api_root: str = "crossfeed"
    page_size: int = 100
    max_page_size: int = 1000
    tls_cert: Path | None = None
    tls_key: Path | None = None
    users: dict[str, str] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)


def check_bind(bind: str, tls: bool) -> None:
    try:
        address = ipaddress.ip_address(bind)
    except ValueError:
        raise TaxiiConfigError(f"taxii.bind must be an IP address, not {bind!r}") from None
    if address.is_unspecified:
        raise TaxiiConfigError(
            "taxii.bind may not be a wildcard address: the server must never listen on the "
            "diode interface; name the address of the interface it should serve"
        )
    if not address.is_loopback and not tls:
        raise TaxiiConfigError("taxii.bind is not a loopback address; set tls_cert and tls_key")


def load_taxii_config(path: Path) -> TaxiiConfig:
    with path.open("rb") as handle:
        raw = tomllib.load(handle)
    unknown = set(raw) - {"taxii"}
    if unknown:
        raise TaxiiConfigError(f"unknown table {sorted(unknown)[0]}")
    table = dict(raw.get("taxii", {}))
    users = table.pop("users", {})
    tokens = table.pop("tokens", {})
    known = {
        "index": str,
        "allow_list": str,
        "bind": str,
        "port": int,
        "title": str,
        "description": str,
        "api_root": str,
        "page_size": int,
        "max_page_size": int,
        "tls_cert": str,
        "tls_key": str,
    }
    for key, value in table.items():
        if key not in known:
            raise TaxiiConfigError(f"unknown key taxii.{key}")
        if not isinstance(value, known[key]) or isinstance(value, bool):
            kind = "a string" if known[key] is str else "an integer"
            raise TaxiiConfigError(f"taxii.{key} must be {kind}")
    if "index" not in table:
        raise TaxiiConfigError("taxii.index is required")
    paths = {
        key: Path(table.pop(key))
        for key in ("index", "allow_list", "tls_cert", "tls_key")
        if key in table
    }
    config = TaxiiConfig(**table, **paths, users=dict(users), tokens=dict(tokens))
    validate(config)
    return config


def validate(config: TaxiiConfig) -> None:
    if not API_ROOT.match(config.api_root):
        raise TaxiiConfigError("taxii.api_root: lowercase letters, digits, '-' and '_'")
    if not 1 <= config.port <= 65535:
        raise TaxiiConfigError("taxii.port must be between 1 and 65535")
    if not 1 <= config.max_page_size <= MAX_PAGE_SIZE:
        raise TaxiiConfigError(f"taxii.max_page_size must be between 1 and {MAX_PAGE_SIZE}")
    if not 1 <= config.page_size <= config.max_page_size:
        raise TaxiiConfigError("taxii.page_size must be between 1 and max_page_size")
    if (config.tls_cert is None) != (config.tls_key is None):
        raise TaxiiConfigError("taxii.tls_cert and taxii.tls_key go together")
    check_bind(config.bind, config.tls_cert is not None)
    for name, stored in config.users.items():
        if not NAME.match(name) or not isinstance(stored, str) or not SCRYPT.match(stored):
            raise TaxiiConfigError(
                f"taxii.users.{name} must be a hash from `crossfeed taxii-credential --user`"
            )
    for name, stored in config.tokens.items():
        if not NAME.match(name) or not isinstance(stored, str) or not TOKEN_HASH.match(stored):
            raise TaxiiConfigError(
                f"taxii.tokens.{name} must be a hash from `crossfeed taxii-credential --token`"
            )
    if not config.users and not config.tokens:
        raise TaxiiConfigError("no credentials: add [taxii.users] or [taxii.tokens]")


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = secrets.token_bytes(16) if salt is None else salt
    n, r, p = 2**14, 8, 1
    digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${salt.hex()}${digest.hex()}"


def check_password(stored: str, password: str) -> bool:
    match = SCRYPT.match(stored)
    if match is None:
        return False
    n, r, p = (int(match.group(i)) for i in (1, 2, 3))
    digest = hashlib.scrypt(
        password.encode(),
        salt=bytes.fromhex(match.group(4)),
        n=n,
        r=r,
        p=p,
        dklen=32,
        maxmem=64 * 1024 * 1024,
    )
    return hmac.compare_digest(digest.hex(), match.group(5))


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


class Authenticator:
    """Checks an Authorization header against the configured credentials."""

    # Successful Basic logins are remembered by a digest of the header, so that a client
    # polling page after page does not pay for scrypt on every request.
    REMEMBER = 64

    def __init__(self, users: dict[str, str], tokens: dict[str, str]) -> None:
        self.users = dict(users)
        self.tokens = dict(tokens)
        self._known: dict[str, str] = {}

    def principal(self, header: str | None) -> str | None:
        """The user or token name the header proves, or None."""
        if not header:
            return None
        scheme, _, credentials = header.partition(" ")
        scheme, credentials = scheme.lower(), credentials.strip()
        # "Token" is what some TAXII clients send in place of "Bearer".
        if scheme in ("bearer", "token") and credentials:
            presented = hash_token(credentials)
            found = None
            for name, stored in self.tokens.items():
                if hmac.compare_digest(presented, stored):
                    found = name
            return found
        if scheme == "basic" and credentials:
            remembered = hashlib.sha256(header.encode()).hexdigest()
            if remembered in self._known:
                return self._known[remembered]
            try:
                user, _, password = (
                    base64.b64decode(credentials, validate=True).decode().partition(":")
                )
            except (binascii.Error, UnicodeDecodeError):
                return None
            stored = self.users.get(user)
            if stored is None or not check_password(stored, password):
                return None
            if len(self._known) >= self.REMEMBER:
                self._known.pop(next(iter(self._known)))
            self._known[remembered] = user
            return user
        return None
