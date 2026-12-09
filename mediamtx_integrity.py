"""Integrity check for a downloaded MediaMTX archive (standard library only).

MediaMTX releases from v1.13.0 on publish a `checksums.sha256` asset next to the archives, in the
`sha256sum` format: `<64 hex digits> *<file name>` (or two spaces instead of ` *`). The portal downloads that file
from the same release as the archive and compares the SHA-256 of the archive with the line for its name before
anything is unpacked.

What this does and does not do: it detects a corrupted or swapped archive (a damaged transfer, a changed file on a
mirror or cache). It does not detect a compromised release, because the archive and its checksum file come from the
same origin: whoever can replace the archive of a release can replace the checksum file too.

Used by update_manager.py (the Update Manager job) and setup.py (`install-mediamtx`).
"""

import hashlib
import re
from urllib.parse import urlsplit

CHECKSUM_ASSET = "checksums.sha256"
MAX_ARCHIVE_BYTES = 150 << 20      # the Linux archives are about 20 to 30 MB
MAX_CHECKSUM_BYTES = 64 << 10      # one line per asset, a few KB
MAX_REDIRECT_BODY_BYTES = 64 << 10  # the body of a 3xx answer, which urllib reads to the end before it follows the redirect

_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})[ \t]+\*?(.+?)\s*$")


# Where a download may be sent on by a redirect: https only, and only these hosts. A release asset on github.com is
# really answered with a redirect to its storage host.
REDIRECT_HOSTS = frozenset({"api.github.com", "github.com", "objects.githubusercontent.com",
                            "release-assets.githubusercontent.com", "codeload.github.com"})
MAX_REDIRECTS = 5


def _origin(url: str):
    u = urlsplit(url)
    try:
        port = u.port
    except ValueError:
        port = -1
    return (u.scheme, (u.hostname or "").lower(), port or {"https": 443, "http": 80}.get(u.scheme))


def redirect_allowed(url: str, base_urls=()) -> bool:
    """True when a redirect to `url` may be followed: https on port 443, no credentials in the address, on one of
    REDIRECT_HOSTS. An address on the same origin as one of `base_urls` (the configured GitHub addresses, which a
    test points at a loopback fake) is also allowed."""
    try:
        u = urlsplit(url)
        if u.username is not None or u.password is not None or "@" in u.netloc:
            return False        # an address with a user name or password is refused before anything else (even on the base origin)
        scheme, host, port = _origin(url)
        if scheme == "https" and host in REDIRECT_HOSTS and port == 443:
            return True
        return any(_origin(b) == (scheme, host, port) and scheme in ("http", "https") for b in base_urls)
    except ValueError:
        return False


class IntegrityError(RuntimeError):
    """The archive cannot be trusted to be the one the release published; the message says why."""


_TAG_RE = re.compile(r"v?[0-9]+\.[0-9]+\.[0-9]+")      # ASCII digits only; fullmatch, so no trailing newline either


def tag_version(tag) -> str:
    """The version (X.Y.Z, no leading v) of a release tag, or raise IntegrityError. The one check every download
    address passes before it is built: a tag GitHub's API returns is data from outside and never goes into an address
    unless it is exactly `v?X.Y.Z`."""
    if not isinstance(tag, str) or len(tag) > 40 or not _TAG_RE.fullmatch(tag):
        shown = repr(tag)[:40] if not isinstance(tag, str) else repr(tag[:40])
        raise IntegrityError(f"the release tag {shown} is not a version number (expected X.Y.Z); nothing was downloaded")
    return tag[1:] if tag[:1] == "v" else tag


def archive_name(version: str) -> str:
    return f"mediamtx_v{tag_version(version)}_linux_amd64.tar.gz"


def release_urls(base: str, version: str) -> tuple:
    """(archive URL, checksum file URL) of one release, both from the same release path."""
    version = tag_version(version)
    root = f"{base.rstrip('/')}/bluenviron/mediamtx/releases/download/v{version}"
    return f"{root}/{archive_name(version)}", f"{root}/{CHECKSUM_ASSET}"


def parse_checksums(text: str) -> dict:
    """{file name: lower-case hex digest} from the text of a checksums.sha256 file. Lines that do not fit are ignored."""
    out = {}
    for line in (text or "").splitlines():
        m = _LINE_RE.match(line.strip())
        if m:
            out[m.group(2)] = m.group(1).lower()
    return out


def expected_digest(checksum_text: str, name: str) -> str:
    """The published digest for `name`, or raise IntegrityError when the file has no line for it."""
    digest = parse_checksums(checksum_text).get(name)
    if not digest:
        raise IntegrityError(f"{CHECKSUM_ASSET} has no entry for {name}")
    return digest


def sha256_of_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_archive(path, name: str, checksum_text: str) -> str:
    """Raise IntegrityError unless the file at `path` has the digest the release published for `name`.
    Returns the digest on success."""
    want = expected_digest(checksum_text, name)
    got = sha256_of_file(path)
    if got != want:
        raise IntegrityError(f"SHA-256 mismatch for {name}: the release lists {want}, the download is {got}")
    return got
