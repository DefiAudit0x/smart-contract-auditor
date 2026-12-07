"""Offline HTTP-client send observation assembler, with no transport capability.

The caller supplies captured facts. This module neither performs a send nor
attests server receipt/parsing, token admission or weights execution. Authority
references require independent validation in later governance stages.
"""
from dataclasses import dataclass
from .evidence import Attempt, ObserverAuthority, Submission, Binding, HistoryEvent

__all__ = ("LBSObserver",)


@dataclass(frozen=True, kw_only=True)
class LBSObserver:
    authority: ObserverAuthority

    def __post_init__(self):
        if type(self.authority) is not ObserverAuthority:
            raise ValueError("explicit observer authority required")
        self.authority.verify_integrity()

    def record(self, *, binding: Binding, submission: Submission,
               history: tuple[HistoryEvent, ...], disclosure_ref: str,
               prework_election_ref: str, selection_reason_ref: str,
               retained_attempt_refs: tuple[str, ...] = ()) -> Attempt:
        """Record only LBS facts; no callbacks, mutable sinks or W1 objects."""
        if submission.observer != self.authority:
            raise ValueError("observation authority differs")
        return Attempt(binding=binding, submission=submission, history=history,
                       disclosure_ref=disclosure_ref,
                       prework_election_ref=prework_election_ref,
                       selection_reason_ref=selection_reason_ref,
                       retained_attempt_refs=retained_attempt_refs)
