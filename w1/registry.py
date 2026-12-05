"""Closed Appendix A draft inventory, not live-route or operational acceptance.

All descriptions below are transcribed from the recorded approved contract.
The Acceptance List release itself remains DRAFT / UNVERIFIED. Each source
branch is its own row; HTTP denominator metadata is NOT a count of these rows
(CLI and Telegram are outside it). No unnamed source/profile variant is implied.
"""
from dataclasses import dataclass
from enum import Enum

from .authority import ACCEPTANCE_LIST_VERSION, RECORDED_CONTRACT_SHA256
from .models import Immutable


class Eligibility(str, Enum):
    K = "K"
    Q = "Q"
    F = "F"
    X = "X"


class Profile(str, Enum):
    S = "Standard"
    M = "Multi"
    P = "Parallel"
    H = "Hierarchical"
    A = "AutoPoC"


class ConditionalState(str, Enum):
    NOT_ESTABLISHED = "Not established"
    ESTABLISHED = "Established"
    NO_CURRENT_ACCEPTANCE = "No current acceptance"
    NOT_APPLICABLE = "Not applicable"


@dataclass(frozen=True)
class DeclaredVariant(Immutable):
    source: str
    profile: Profile | None
    disposition: str
    per_file: bool
    # Exact approved operational support variants are not supplied by Appendix A.
    language: str | None
    extension: str | None
    encoding: str | None


@dataclass(frozen=True)
class RouteRow(Immutable):
    key: str
    entry: str
    eligibility: Eligibility
    conditional_acceptance: ConditionalState
    evidence_verified: bool
    operational_approval: bool
    variants: tuple[DeclaredVariant, ...]

    @property
    def unmapped(self):
        return any(v.profile is None and "Unmapped" in v.disposition for v in self.variants)


@dataclass(frozen=True)
class ExcludedBoundary(Immutable):
    interface: str
    entries: tuple[str, ...]


@dataclass(frozen=True)
class HTTPReconciliation(Immutable):
    registrations: int = 81
    explicit_registrations: int = 79
    generated_registrations: int = 2
    registration_counts: tuple[tuple[str, int], ...] = (("K", 12), ("Q", 0), ("F", 2), ("X", 67))
    branches: int = 85
    branch_counts: tuple[tuple[str, int], ...] = (("K", 15), ("Q", 0), ("F", 3), ("X", 67))
    registration_numbers: tuple[tuple[str, tuple[int, ...]], ...] = (
        ("K", (16, 44, 45, 46, 48, 49, 50, 57, 71, 72, 73, 74)),
        ("Q", ()), ("F", (20, 77)),
        ("X", tuple(list(range(1, 16)) + list(range(17, 20)) + list(range(21, 44)) + [47] +
                    list(range(51, 57)) + list(range(58, 71)) + [75, 76] + list(range(78, 82)))),
    )
    historical_classification: tuple[tuple[str, int], ...] = (("IN SCOPE", 14), ("CONDITIONAL", 15), ("OUT OF SCOPE", 52))

    def __post_init__(self):
        super().__post_init__()
        numbers = tuple(n for _, values in self.registration_numbers for n in values)
        if (self.registrations != 81 or self.branches != 85 or
                self.registration_counts != (("K", 12), ("Q", 0), ("F", 2), ("X", 67)) or
                self.branch_counts != (("K", 15), ("Q", 0), ("F", 3), ("X", 67)) or
                self.explicit_registrations + self.generated_registrations != self.registrations or
                sum(n for _, n in self.registration_counts) != self.registrations or
                sum(n for _, n in self.branch_counts) != self.branches or
                sorted(numbers) != list(range(1, 82)) or len(set(numbers)) != 81 or
                any(len(dict(self.registration_numbers)[key]) != n for key, n in self.registration_counts)):
            raise ValueError("HTTP registration/branch reconciliation is inconsistent")


@dataclass(frozen=True)
class DraftRegistry(Immutable):
    schema_version: int
    version: str
    specification_sha256: str
    status: str
    owner_approval_ref: str | None
    rows: tuple[RouteRow, ...]
    exclusions: tuple[ExcludedBoundary, ...]
    non_audit_registration_groups: tuple[tuple[str, str], ...]
    reconciliation: HTTPReconciliation
    proposed_text_support: str

    def __post_init__(self):
        super().__post_init__()
        if self.schema_version != 1 or self.status != "DRAFT / UNVERIFIED" or self.owner_approval_ref is not None:
            raise ValueError("this draft registry cannot imply an approved release")
        expected = {row[0] for row in _ROWS} | {row[0] for row in _FUTURE}
        if len({r.key for r in self.rows}) != len(self.rows) or {r.key for r in self.rows} != expected:
            raise ValueError("closed draft rows cannot be added, removed or duplicated")
        if self.version != ACCEPTANCE_LIST_VERSION or self.specification_sha256 != RECORDED_CONTRACT_SHA256:
            raise ValueError("draft registry identity differs from the recorded specification")

    def lookup(self, key):
        matches = tuple(r for r in self.rows if r.key == key)
        if len(matches) != 1:
            raise KeyError(key)
        return matches[0]

    @property
    def http_non_audit_entries(self):
        return tuple(entry.replace("`", "") for _, entries in self.non_audit_registration_groups
                     for entry in entries.split(", "))

    def lookup_exclusion(self, interface, entry):
        # X uses the actual named entry and interface, not invented X row numbers.
        non_audit = interface == "HTTP non-audit" and entry in self.http_non_audit_entries
        if not non_audit and not any(g.interface == interface and entry in g.entries for g in self.exclusions):
            raise KeyError((interface, entry))
        return RouteRow(entry, entry, Eligibility.X, ConditionalState.NOT_APPLICABLE, False, False, ())


# Literal row identities, chains and profile dispositions (Appendix A.2-A.5).
_ROWS = (
    ('K01', 'Single editor buffer → capture/reduction/assembly → stream preparation at `/api/analyze/stream`', 'Unmapped — qualified core-profile mapping not established'),
    ('K02', 'Multi-file editor → active/inactive capture, joining/markers/reduction → stream preparation', 'Unmapped — qualified core-profile mapping not established; per-file map required'),
    ('K03', 'Direct JSON client `/api/analyze/stream` → reduction/pre-scan/prompt → stream preparation', 'Unmapped — qualified core-profile mapping not established'),
    ('K04', 'Upload `/api/analyze` → storage/decoding/preparation → local loader/dispatch', 'Unmapped — no specific qualified profile or finite profile set established'),
    ('K05', '`/api/analyze/json` → intake reduction/preparation → dispatch', 'Unmapped — no specific qualified profile or finite profile set established'),
    ('K06', '`/api/analyze_github` → enumeration/selection/reduction/joining → `download_contracts`/dispatch', 'Unmapped — no specific qualified profile or finite profile set established'),
    ('K07', '`/api/analyze/github` → enumeration/reduction/joining/direct prompt → streaming collector', 'Unmapped — qualified core-profile mapping not established'),
    ('K08', '`/api/analyze_chain` → Explorer extraction/joining/preparation → `load_from_explorer`/dispatch', 'Unmapped — no specific qualified profile or finite profile set established'),
    ('K09', '`/api/analyze/project` ZIP → validation/filtering/decoding/reduction/assembly → project prompt', 'Unmapped — qualified core-profile mapping not established; declared relationships/context required'),
    ('K10', '`/batch` folder → discovery/selection/per-file preparation → `batch_audit`', 'per-file S'),
    ('K11', '`/batch` archive → validation/extraction/selection/decoding → Batch', 'per-file S'),
    ('K12', '`/v1/audit` JSON → profile preparation → dispatch', 'Unmapped — no specific qualified profile or finite profile set established'),
    ('K13', '`/v1/analyze/file` upload → storage/decoding/preparation → local loader', 'S'),
    ('K14', '`/v1/contract/<chain>/<address>` → Explorer package assembly → Explorer loader', 'S'),
    ('K15', '`/v1/batch` folder → root validation/discovery/per-file preparation → Batch', 'per-file S'),
    ('T01', '`/audit <code>` → command separation/trimming/reduction → `_run_audit`', 'S, subject to proof'),
    ('T02', 'Generic free text → classification/body boundary/reduction → `_run_audit`', 'S, subject to proof'),
    ('T03', 'Non-ZIP document → download/byte-text conversion/reduction → document handler/audit', 'S, subject to proof'),
    ('T04', 'ZIP document → filtering/skips/decoding/joining/reduction → Telegram ZIP collector/audit', 'S; entry map'),
    ('T05', 'GitHub link → enumeration/selection/joining/reduction → repository loader/audit', 'S; immutable revision'),
    ('T06', 'Explorer address → provider selection/extraction/joining/reduction → Telegram Explorer collector', 'S; chain/package identity'),
    ('T07', '`/poc <code>` → command separation/reduction/preparation → `_run_poc`/dispatch', 'A, subject to proof'),
    ('I01', '1: built-in demo → `run_audit`', 'S'),
    ('I02', '2: GitHub sole contract → `_github_flow`/`run_audit`', 'S'),
    ('I03', '2: GitHub chosen contract → index/`run_audit`', 'S'),
    ('I04', '2: GitHub `0/all` → per-file loop', 'Per-file S'),
    ('I05', '3: local file → loader/`run_audit`', 'S'),
    ('I06', '4: GitHub sole contract → `run_multi`', 'M'),
    ('I07', '4: GitHub chosen contract → `run_multi`', 'M'),
    ('I08', '4: GitHub `0/all` → per-file audits then sentinel', 'Q only for per-file S; no complete M inference'),
    ('I09', '5: GitHub sole contract → hierarchy', 'H'),
    ('I10', '5: GitHub chosen contract → hierarchy', 'H'),
    ('I11', '5: GitHub `0/all` → per-file audits then sentinel', 'Q only for per-file S; no complete H inference'),
    ('I12', '13: local file → `run_critique`', 'Unmapped — source audit plus critique candidate; no sixth profile or PoC inference'),
    ('I13', '15: local file → `run_parallel`', 'P; fixed workers and aggregation'),
    ('I14', '16: Move file → `move_hierarchical_audit`', 'Unmapped — Move Hierarchical candidate only; separate Move support/table required [P]'),
    ('I15', '16: Move directory → selection/decoding/joining → Move analysis', 'Unmapped — Move Hierarchical candidate only; separate Move support/table/map required [P]'),
    ('I16', '21: local file → `run_audit` → webhook', 'S audit only; webhook is delivery'),
    ('FQ01', '`--demo`', 'Default S'),
    ('FQ02', '`--demo`', '`--autopoc`: A'),
    ('FQ03', '`--demo`', '`--critique`: Unmapped — source audit plus critique candidate; no AutoPoC verification inference'),
    ('FQ04', '`--demo`', '`--hierarchical`: H'),
    ('FQ05', '`--demo`', '`--multi`: M'),
    ('FQ06', '`--file PATH`', 'Default S'),
    ('FQ07', '`--file PATH`', '`--autopoc`: A'),
    ('FQ08', '`--file PATH`', '`--critique`: Unmapped — source audit plus critique candidate; no AutoPoC verification inference'),
    ('FQ09', '`--file PATH`', '`--hierarchical`: H'),
    ('FQ10', '`--file PATH`', '`--multi`: M'),
    ('FQ11', '`--github URL --contract-index N`', 'Default S'),
    ('FQ12', '`--github URL --contract-index N`', '`--autopoc`: A'),
    ('FQ13', '`--github URL --contract-index N`', '`--critique`: Unmapped — source audit plus critique candidate; no AutoPoC verification inference'),
    ('FQ14', '`--github URL --contract-index N`', '`--hierarchical`: H'),
    ('FQ15', '`--github URL --contract-index N`', '`--multi`: M'),
    ('FQ16', '`--github URL` without index', 'Per-file S loop, then return'),
)

_FUTURE = (('/project folder', '/project', 'folder'), ('/project archive', '/project', 'archive'), ('/v1/project', '/v1/project', None))

_EXCLUSIONS = (
    ('HTTP display/specialist/helper', ('`/explorer`', '`/api/analyze/diff`', '`/v1/diff`', '`/gas`', '`/api/gas`', '`/v1/gas`', '`/inhgraph`', '`/permissions`', '`/rules`', '`/api/analyze/malware`', '`/api/grep-arsenal`', '`/api/mcp-scan`', '`/api/ai-detect`', '`/api/zksync-analyze`', '`/api/plugins/run`')),
    ('HTTP generation/export/scoring', ('`/testgen`', '`/api/analyze/fuzz`', '`/v1/tests`', '`/api/analyze/fix`', '`/api/poc`', '`/api/analyze/poc`', '`/api/sarif`', '`/api/hackerone`', '`/cvss`')),
    ('Telegram/lifecycle', ('`/diff`', '`/gas`', '`/pdf` as an auxiliary report branch', 'automatic chain monitoring/re-audit')),
    ('Interactive CLI', ('Menu 6 Opcodes', '7 saved progress', '8 Combined', '9 Storage', '10 Inheritance', '11 Combined-to-JSON', '12 cache stats', '14 configuration', '17 KB stats', '18 Diff', '19 bytecode hex/address/file', '20 Agentic Architecture', 'exit', 'invalid/empty choice')),
    ('CLI flags', ('Effective Opcodes, Combined, Storage, Inheritance, Unified', 'grant capability claim', 'JSON-output capability claim', 'SARIF/webhook as independent audit routes', 'resume', 'cache/KB stats', 'initialization', 'bytecode hex/address/file', 'Agentic Architecture', 'help', 'no admitted source')),
)

_NON_AUDIT_REGISTRATIONS = (
    ('1–14', '`/`, `/app`, `/api/auth/verify`, `/login/github`, `/login/github/callback`, `/logout`, `/account`, GET/POST `/api/account/keys`, DELETE `/api/account/keys/<int:key_id>`, `/report/interactive/<filename>`, `/download/<filename>`, `/report/list`, `/dashboard`'),
    ('24–43', '`/report/view/<filename>`, `/report/hackerone/<filename>`, `/download_pdf/<filename>`, `/privacy`, `/methodology`, `/docs`, `/api-test`, `/api/openapi.json`, `/admin/login`, `/admin`, `/api/admin/login`, `/api/admin/logout`, `/api/admin/check`, `/api/admin/patterns/confirm`, `/api/admin/patterns/learned`, `/api/admin/patterns/learned/confirm`, GET/POST `/api/admin/codes`, `/api/admin/codes/deactivate`, `/cicd`, `/health`'),
    ('51–54, 56, 60', 'GET `/api/history`, GET `/api/history/<int:history_id>`, POST `/api/history`, `/api/quota`, `/api/knowledge/ingest`, `/api/plugins`'),
    ('79–81', '`/v1/health`, web-UI static registration, API-mode static registration'),
)

def _profile(disposition):
    if "Unmapped" in disposition:
        return None
    if disposition.startswith("Q only for per-file S"):
        return Profile.S
    # Only the finite notation actually printed in each row is recognized.
    import re
    found = re.findall(r"(?<![A-Za-z])[SMPHA](?![A-Za-z])", disposition)
    if len(set(found)) != 1:
        raise ValueError("unknown/ambiguous declared profile disposition")
    return Profile[found[0]]


def draft_registry():
    rows = []
    for key, entry, disposition in _ROWS:
        # Move is explicitly a separate support candidate; no core mapping or
        # encoding is inferred. Other rows keep exact support variants unknown.
        move = key in ("I14", "I15")
        variant = DeclaredVariant(entry, _profile(disposition), disposition,
                                  "per-file" in disposition.lower(),
                                  "Move" if move else None, ".move" if move else None, None)
        rows.append(RouteRow(key, entry, Eligibility.K if key.startswith("K") else Eligibility.Q,
                             ConditionalState.NOT_ESTABLISHED, False, False, (variant,)))
    for key, entry, source in _FUTURE:
        variant = DeclaredVariant(source or entry, None,
                                  "intent YES; future target only; NOT ACCEPTED/BROKEN", False, None, None, None)
        rows.append(RouteRow(key, entry, Eligibility.F, ConditionalState.NO_CURRENT_ACCEPTANCE,
                             False, False, (variant,)))
    return DraftRegistry(1, ACCEPTANCE_LIST_VERSION, RECORDED_CONTRACT_SHA256, "DRAFT / UNVERIFIED", None,
                         tuple(rows), tuple(ExcludedBoundary(interface, tuple(entry.replace("`", "") for entry in entries))
                                           for interface, entries in _EXCLUSIONS),
                         _NON_AUDIT_REGISTRATIONS, HTTPReconciliation(),
                         "Solidity source text / .sol where applicable / lossless UTF-8: proposed text-row candidate only; "
                         "exact variants require express declaration and approval; Unmapped stays unresolved")
