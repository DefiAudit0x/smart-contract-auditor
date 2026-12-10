"""RFC 8032 Ed25519 for deterministic TEST seeds, using hashlib only.

Pure Python integer arithmetic is not constant time. This module provisions no
keys and is not a production root-custody implementation.
"""
import hashlib

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
I = pow(2, (P - 1) // 4, P)
IDENTITY = (0, 1, 1, 0)


def _recover(y, sign):
    x2 = (y*y - 1) * pow(D*y*y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x*x - x2) % P:
        x = x * I % P
    if (x*x - x2) % P or (x == 0 and sign):
        raise ValueError('invalid point')
    return P - x if x % 2 != sign else x


def _add(a, b):
    x,y,z,t = a
    u,v,w,s = b
    aa,bb = (y-x)*(v-u)%P, (y+x)*(v+u)%P
    cc,dd = 2*D*t*s%P, 2*z*w%P
    e,f,g,h = bb-aa, dd-cc, dd+cc, bb+aa
    return e*f%P, g*h%P, f*g%P, e*h%P


def _mul(a, n):
    out = IDENTITY
    while n:
        if n & 1:
            out = _add(out, a)
        a = _add(a, a)
        n >>= 1
    return out


def _encode(a):
    x,y,z,_ = a
    inv = pow(z, P-2, P)
    x,y = x*inv%P,y*inv%P
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')


def _decode(raw):
    if type(raw) is not bytes or len(raw) != 32:
        raise ValueError('public point must be 32 bytes')
    v = int.from_bytes(raw, 'little')
    y,sign = v & (2**255-1), v >> 255
    if y >= P:
        raise ValueError('noncanonical point')
    x = _recover(y, sign)
    return x,y,1,x*y%P


_y = 4 * pow(5, P-2, P) % P
_x = _recover(_y, 0)
B = (_x, _y, 1, _x*_y%P)


def _expand(seed):
    if type(seed) is not bytes or len(seed) != 32:
        raise ValueError('secret key must be a 32-byte test seed')
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], 'little')
    return (a & ((1 << 254)-8)) | (1 << 254), h[32:]


def public_key(secret_key):
    return _encode(_mul(B, _expand(secret_key)[0]))


def keypair(seed):
    """Return (32-byte seed, 32-byte public key); no randomness or persistence."""
    return seed, public_key(seed)


def sign(secret_key, message):
    if type(message) is not bytes:
        raise ValueError('message must be bytes')
    a,prefix = _expand(secret_key)
    public = public_key(secret_key)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), 'little') % L
    encoded = _encode(_mul(B, r))
    k = int.from_bytes(hashlib.sha512(encoded + public + message).digest(), 'little') % L
    return encoded + ((r+k*a)%L).to_bytes(32, 'little')


def verify(public_key, message, signature):
    if type(message) is not bytes or type(signature) is not bytes or len(signature) != 64:
        raise ValueError('signature must be 64 bytes and message bytes')
    a, r = _decode(public_key), _decode(signature[:32])
    s = int.from_bytes(signature[32:], 'little')
    if s >= L:
        raise ValueError('noncanonical S')
    # Reject small-order public keys in addition to RFC's cofactored equation.
    if _encode(_mul(a, 8)) == _encode(IDENTITY):
        raise ValueError('small-order public key')
    k = int.from_bytes(hashlib.sha512(signature[:32]+public_key+message).digest(), 'little') % L
    if _encode(_mul(B, 8*s)) != _encode(_mul(_add(r, _mul(a, k)), 8)):
        raise ValueError('Ed25519 verification failed')


def subject_public_key_info(public):
    _decode(public)
    return bytes.fromhex('302a300506032b6570032100') + public


def root_fingerprint(public):
    return hashlib.sha256(b'LBS-CONSOLIDATED-DRAFT/v1/root-key\0' +
                          subject_public_key_info(public)).hexdigest()
