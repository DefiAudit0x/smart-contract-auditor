"""SHA-256 domain-separated framing and Ed25519 verification interface.

Digests are cryptographic SHA-256 over canonical length-prefixed framing:
``LBS-CLOSURE/v3/<domain>\\0`` then each part as 8-byte big-endian length
plus raw bytes. A digest is not a signature and proves no custody.

Ed25519 verification delegates to the in-repo pure-Python RFC 8032
verifier (``w1.lbs.ed25519``); no third-party dependency is required.
That verifier is not constant-time and its module is labelled for test
seeds, so this interface is verification-only, provisions no keys, and
must not be presented as production root custody. Malformed input
returns False (fail-closed); it never raises and never defaults open.
Q6 remains GATE FAIL / DO NOT QUALIFY; 0/35 steps closed.
"""
import hashlib

_PREFIX = b"LBS-CLOSURE/v3/"


def frame(domain, parts):
    if type(domain) is not str or not domain or "\x00" in domain:
        raise ValueError("domain required")
    chunks = [_PREFIX + domain.encode("utf-8") + b"\x00"]
    for part in parts:
        # 1-byte type tag: int/str/bytes/bool/None never collide.
        if part is None:
            tag, raw = b"n", b""
        elif type(part) is bool:
            tag, raw = b"b", b"1" if part else b"0"
        elif type(part) is str:
            tag, raw = b"s", part.encode("utf-8")
        elif type(part) is bytes:
            tag, raw = b"y", part
        elif type(part) is int:
            tag, raw = b"i", str(part).encode("ascii")
        else:
            raise ValueError("frame parts must be str, bytes, int, bool, or None")
        chunks.append(tag)
        chunks.append(len(raw).to_bytes(8, "big"))
        chunks.append(raw)
    return b"".join(chunks)


def sha256_digest(domain, parts):
    """64 lowercase hex chars: SHA-256 of domain-separated framing."""
    return hashlib.sha256(frame(domain, parts)).hexdigest()


def sha256_bytes(domain, data):
    if type(data) is not bytes:
        raise ValueError("data bytes required")
    return sha256_digest(domain, (data,))


def _unhex(value, length):
    if type(value) is bytes and len(value) == length:
        return value
    if type(value) is str and len(value) == length * 2:
        try:
            raw = bytes.fromhex(value)
        except ValueError:
            return None
        if raw.hex() == value:  # lowercase canonical hex only
            return raw
    return None


def verify_ed25519(public_key, message, signature):
    """True only for a valid Ed25519 signature; False otherwise.

    public_key: 32 bytes or 64 lowercase hex; signature: 64 bytes or
    128 lowercase hex; message: bytes. Any malformed, non-canonical,
    small-order, or mismatched input fails closed with False.
    """
    pub = _unhex(public_key, 32)
    sig = _unhex(signature, 64)
    if pub is None or sig is None or type(message) is not bytes:
        return False
    try:
        from . import ed25519
        ed25519.verify(pub, message, sig)
    except Exception:
        return False
    return True


def verify_signed(domain, parts, public_key, signature):
    """Ed25519 over framed domain/parts; label alone never suffices."""
    try:
        message = frame(domain, parts)
    except (ValueError, TypeError):
        return False
    return verify_ed25519(public_key, message, signature)


def public_key_fingerprint(public_key):
    """SHA-256 fingerprint (64 lowercase hex) of a 32-byte public key,
    or None if malformed. Pin this out-of-band (root/registry)."""
    pub = _unhex(public_key, 32)
    if pub is None:
        return None
    return sha256_digest("root-key-fingerprint", (pub,))


def verify_signed_pinned(domain, parts, public_key, signature,
                         pinned_public_key=None, pinned_fingerprint=None):
    """Signed verification bound to a pinned key/fingerprint.

    A caller-supplied key alone is never sufficient: at least one pin
    (expected public key or its fingerprint, provisioned out-of-band
    from the pinned root/registry) is required, the presented key must
    match every supplied pin, and the signature must verify. Any
    missing/mismatched pin fails closed."""
    if pinned_public_key is None and pinned_fingerprint is None:
        return False
    pub = _unhex(public_key, 32)
    if pub is None:
        return False
    if pinned_public_key is not None:
        if _unhex(pinned_public_key, 32) != pub:
            return False
    if pinned_fingerprint is not None:
        if type(pinned_fingerprint) is not str or \
                pinned_fingerprint != public_key_fingerprint(pub):
            return False
    return verify_signed(domain, parts, pub, signature)
