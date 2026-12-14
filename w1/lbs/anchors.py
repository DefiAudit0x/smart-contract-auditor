"""Required independent-anchor ports and exact readback checks.

Infrastructure selection remains a REV1 §13.2 blocker. SQLite is a durable
local index ONLY, never independent storage. No production anchor is supplied.
confirm_ledger must attest the CURRENT anti-rollback head, not old membership.
current_head(namespace) fetches the authenticated (sequence, SealRef) pair.
Ports attest exact original record/blob bytes; truthy results are insufficient.
"""
from .rolekeys import require
from . import canonical as c


class AnchorVerifier:
    def __init__(self, port):
        self.port = port

    def persist(self, record):
        require(self.port.persist(record), 'independent persistence')
        require(self.port.confirm(record), 'exact independent record readback')

    def current(self, namespace, sequence, head):
        fetched = self.port.current_head(namespace)
        if (type(fetched) is not tuple or len(fetched) != 2
                or type(fetched[0]) is not int or type(fetched[1]) is not c.SealRef
                or fetched != (sequence, head)):
            raise ValueError('fetched current independent ledger head mismatch')
        require(self.port.confirm_ledger(namespace, head), 'current independent ledger head')

    def verify(self, record, namespace, head):
        if record.ref != head or record.core['issuer_namespace'] != namespace:
            raise ValueError('anchor/replayed head mismatch')
        require(self.port.confirm(record), 'exact independent record readback')
        require(self.port.confirm_ledger(namespace, head), 'current independent ledger head')

    def blob(self, ref, data):
        if type(data) is not bytes or type(ref) is not c.BlobRef:
            raise ValueError('exact blob bytes/reference required')
        if ref.size_bytes != len(data) or ref.digest != c.blob_digest(ref.record_type, data):
            raise ValueError('blob digest/size mismatch')
        require(self.port.confirm_blob(ref, data), 'exact independent blob readback')
