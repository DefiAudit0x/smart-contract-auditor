import os, sys, json, time, logging, threading, re, tempfile, zipfile, itertools
from concurrent.futures import ThreadPoolExecutor
from difflib import unified_diff
from uuid import uuid4
sys.path.insert(0, os.path.dirname(__file__))

logger = logging.getLogger(__name__)

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

WEB_UI_URL = os.environ.get("WEB_UI_URL", "https://auditor-bot.onrender.com")
GITHUB_RE = re.compile(r"github\.com/([^/\s]+)/([^/\s]+)")
ADDRESS_RE = re.compile(r"0x[a-fA-F0-9]{40}")
EXTENSIONS = {".sol": "solidity", ".vy": "vyper", ".move": "move", ".clsp": "chialisp", ".clib": "chialisp"}
MAX_WORKERS = 4
STATS_FILE = os.path.join(os.path.dirname(__file__), "bot_stats.json")
# Stats file is load-modify-saved from several worker threads (M16
# remediation): without this lock updates get lost and torn JSON.
_stats_lock = threading.Lock()
CHAIN_EXPLORERS = {
    "etherscan": {"api": "https://api.etherscan.io/api", "key_var": "ETHERSCAN_API_KEY"},
    "bscscan": {"api": "https://api.bscscan.com/api", "key_var": "BSCSCAN_API_KEY"},
    "polygonscan": {"api": "https://api.polygonscan.com/api", "key_var": "POLYGONSCAN_API_KEY"},
    "arbiscan": {"api": "https://api.arbiscan.io/api", "key_var": "ARBISCAN_API_KEY"},
    "snowtrace": {"api": "https://api.snowtrace.io/api", "key_var": "SNOWTRACE_API_KEY"},
}
SOURCE_EXTS = {".sol", ".vy", ".move", ".clsp", ".clib", ".rs", ".py"}


class RateLimiter:
    def __init__(self, max_requests: int = 5, window: int = 60):
        self.max = max_requests
        self.window = window
        self._requests: dict = {}
        self._lock = threading.Lock()

    def allow(self, user_id: int) -> bool:
        import time
        now = time.time()
        with self._lock:
            reqs = self._requests.get(user_id, [])
            reqs = [t for t in reqs if t > now - self.window]
            if len(reqs) >= self.max:
                self._requests[user_id] = reqs
                return False
            reqs.append(now)
            self._requests[user_id] = reqs
            return True


class TelegramExecutionContext:
    """Opt-in, invocation-local W1 accounting for Telegram's seven Q chains.

    The bot injects its send/callback surface. A W1Service is always supplied
    by the caller; no store, identity, support variant, GitHub token, Explorer
    provider, or AutoPoC environment is selected here.
    """
    def __init__(self, service, *, support_variant=None, github_provider=None,
                 autopoc_factory=None, excerpt_limit=1600):
        self.service = service
        self.support_variant = support_variant
        self.github_provider = github_provider
        self.autopoc_factory = autopoc_factory
        self.excerpt_limit = excerpt_limit
        self.bot = None
        self.pending_selection = {}
        self.pending_consent = {}
        self.records = []
        self.linked_runs = {}

    def attach(self, bot):
        self.bot = bot

    def persist(self, chain, kind, **data):
        record = dict(telegram_schema=1, chain_id=chain, kind=kind, **data)
        ref = self.service.put(chain, json.dumps(record, sort_keys=True, ensure_ascii=False))
        if not self.service.check(self.service.refs(chain)).valid:
            raise OSError("Telegram W1 evidence unavailable")
        self.records.append(record)
        return ref

    def begin(self, row, raw, requested, *, chat_id, user_id, **parsed):
        chain = uuid4().hex
        self.persist(chain, "command", row_id=row, raw=raw, parsed=parsed,
            requested_dispatch=requested, chat_id=chat_id, user_id=user_id,
            lexical_capture="exact Telegram message text",
            source_reduction="none at command capture")
        self.persist(chain, "requested-dispatch", row_id=row,
            requested_dispatch=requested, chat_id=chat_id, user_id=user_id)
        return chain

    def effective(self, chain, row, dispatch, profile, **details):
        self.persist(chain, "effective-dispatch", row_id=row,
            effective_dispatch=dispatch, profile=profile,
            registry_disposition=self._disposition(row), **details)

    @staticmethod
    def _disposition(row):
        from w1.registry import draft_registry
        try:
            entry = draft_registry().lookup(row)
        except KeyError:
            return "Unmapped — no Telegram acceptance row"
        return entry.variants[0].disposition

    def blocked(self, chain, row, reason, *, profile=None, **details):
        if not any(r.get("chain_id") == chain and r.get("kind") == "effective-dispatch" for r in self.records):
            self.effective(chain, row, "blocked", profile,
                blocker=reason, **details)
        result = dict(disposition="WITHHELD", envelope=None, blockers=[reason], profile=profile, **details)
        self._send_result(chain, row, result)
        return result

    def _excerpt(self, chain, row, result):
        from w1.delivery import NON_CLAIMS
        envelope = result.get("envelope")
        child = result.get("run_id")
        full_ref = child or chain
        if child:
            try:
                disclosure_event = next((e for e in reversed(self.service.events(child))
                                         if e.kind == "w1-disclosure"), None)
                if disclosure_event:
                    full_ref = disclosure_event.data.get("ref") or child
            except Exception:
                pass
        material = {}
        if isinstance(envelope, dict):
            material = {k: v for k, v in envelope.items()
                        if k not in ("report", "analytical_findings", "analytical_conclusions")}
        metadata = dict(row_id=row, disposition=result.get("disposition"),
            material_labels=material, blockers=result.get("blockers", ()),
            disclosure_id=result.get("disclosure_id"),
            full_disclosure_ref=full_ref, telegram_chain_ref=chain,
            coverage_scope="child labels apply only to effective analyzer input; see Telegram intake/reductions",
            non_claims=NON_CLAIMS,
            operational_approval=False, evidence_verified=False)
        report = (envelope.get("report") or "") if isinstance(envelope, dict) else ""
        return "W1-TELEGRAM: " + json.dumps(metadata, sort_keys=True, ensure_ascii=False) + "\n\n" + report[:self.excerpt_limit]

    def _send_result(self, chain, row, result):
        from w1.delivery import NON_CLAIMS
        record = dict(row_id=row, result=result, non_claims=NON_CLAIMS,
            operational_approval=False, evidence_verified=False)
        ref = self.persist(chain, "result", **record)
        child = result.get("run_id")
        if child:
            self.persist(chain, "child-link", row_id=row, child_run_id=child)
        refs = self.service.refs(chain)
        if child:
            refs += self.service.refs(child)
        for linked in self.linked_runs.get(chain, ()):
            refs += self.service.refs(linked)
        if not self.service.check(refs).valid:
            raise OSError("Telegram/child delivery dependencies unavailable")
        chat_id = self._chat_for(chain)
        if chat_id is not None:
            text = self._excerpt(chain, row, result)
            # _send has an existing 4000-character transport cap. Preserve all
            # material metadata across messages; limit only the report excerpt.
            for offset in range(0, len(text), 4000):
                self.bot._send(chat_id, text[offset:offset + 4000])
        return ref

    def _chat_for(self, chain):
        for record in reversed(self.records):
            if record.get("chain_id") == chain and record.get("kind") == "command":
                return record.get("chat_id")
        return None

    def source(self, chain, row, raw, code, filename, *, requested, reduction, original=None):
        """Preserve received material and account for each source reduction."""
        from w1.snapshot import digest, source_bytes
        original = code.encode("utf-8") if original is None else original
        self.service.put(chain, original, "telegram-intake")
        unit = source_bytes(chain + ":source", filename, 0, original)
        analyzer_input = code[:3000]
        reduction = dict(reduction, run_audit_input_chars=len(analyzer_input),
            run_audit_slice_chars=3000, run_audit_slice_applied=len(code) > 3000)
        self.persist(chain, "source-separation", row_id=row, raw=raw,
            filename=filename, original_digest=digest(original),
            decoded_text=unit.decoded.text, reduction=reduction,
            pre_audit_source=code, effective_source=analyzer_input,
            effective_source_digest=digest(analyzer_input))
        if len(analyzer_input) < 1:
            return self.blocked(chain, row, "empty source after Telegram preparation")
        self.effective(chain, row, requested, "Standard", filename=filename,
            original_digest=digest(original), effective_source_digest=digest(analyzer_input),
            reduction=reduction)
        result = self.service.submit(analyzer_input.encode("utf-8"), filename,
            support_variant=self.support_variant, parent=chain)
        return self._handle_standard_result(chain, row, result)

    def _handle_standard_result(self, chain, row, result):
        disclosure_id = result.get("disclosure_id")
        if disclosure_id:
            disclosure = self.service.disclosure(result["run_id"])
            dimensions = tuple(d for d, needed in (("source", disclosure.source_limited),
                ("profile", disclosure.profile_limited)) if needed)
            token = uuid4().hex
            command = next((r for r in reversed(self.records)
                            if r.get("chain_id") == chain and r.get("kind") == "command"), {})
            pending = dict(token=token, chain=chain, row_id=row, run=result["run_id"],
                disclosure_id=disclosure_id, dimensions=dimensions, index=0,
                chat_id=command.get("chat_id"), user_id=command.get("user_id"))
            self.pending_consent[token] = pending
            self.persist(chain, "consent-offered", row_id=row, run_id=result["run_id"],
                disclosure_id=disclosure_id, dimensions=dimensions,
                chat_id=pending["chat_id"], user_id=pending["user_id"])
            self._send_consent(pending, disclosure)
            self._send_result(chain, row, result)
            return result
        self._send_result(chain, row, result)
        return result

    def _send_consent(self, pending, disclosure):
        from w1.consent import CANCEL, REVISE
        dimension = pending["dimensions"][pending["index"]]
        actions = disclosure.actions(dimension)
        buttons = []
        for index, action in enumerate(actions):
            buttons.append({"text": action, "callback_data": f"w1cons:{pending['token']}:{index}"})
        keyboard = {"inline_keyboard": [[button] for button in buttons]}
        self.bot._send(pending["chat_id"], disclosure.prompt, keyboard=keyboard)

    def handle_callback(self, cb):
        data = cb.get("data", "")
        if data.startswith("w1sel:"):
            return self._select_callback(cb)
        if data.startswith("w1cons:"):
            return self._consent_callback(cb)
        return False

    def _callback_identity(self, cb, pending):
        message = cb.get("message", {})
        sender = cb.get("from", {}).get("id")
        chat = message.get("chat", {}).get("id")
        return (sender is not None and chat is not None and
                sender == pending.get("user_id") and chat == pending.get("chat_id"))

    def _select_callback(self, cb):
        parts = cb.get("data", "").split(":")
        if len(parts) != 3:
            return False
        pending = self.pending_selection.get(parts[1])
        if not pending or not self._callback_identity(cb, pending):
            return False
        try:
            choice = int(parts[2])
        except ValueError:
            return False
        try:
            if choice < 1 or choice > len(pending["candidates"]) + (1 if pending["candidates"] else 0):
                return False
            if pending["inventory_identity"] != pending["inventory"].identity:
                return False
            del self.pending_selection[parts[1]]
            self._answer(cb, "Selection recorded")
            self._execute_selection(pending, choice)
            return True
        except Exception as exc:
            logger.warning("Telegram W1 selection failed: %s", type(exc).__name__)
            self._answer(cb, "Selection unavailable")
            self.blocked(pending["chain"], pending["row_id"],
                "Telegram selection or immutable adapter binding failed", profile=None)
            return True

    def _consent_callback(self, cb):
        parts = cb.get("data", "").split(":")
        if len(parts) != 3:
            return False
        pending = self.pending_consent.get(parts[1])
        if not pending or not self._callback_identity(cb, pending):
            return False
        try:
            from w1.consent import CANCEL, REVISE, confirm
            from w1.snapshot import digest
            index = int(parts[2])
            disclosure = pending.get("disclosure") or self.service.disclosure(pending["run"])
            dimension = pending["dimensions"][pending["index"]]
            actions = disclosure.actions(dimension)
            if index < 0 or index >= len(actions):
                return False
            action = actions[index]
            proof = dict(chat_id=pending["chat_id"], user_id=pending["user_id"],
                run_id=pending["run"], disclosure_id=pending["disclosure_id"],
                dimension=dimension, action=action, callback_query_id=cb.get("id"))
            self.persist(pending["chain"], "consent-callback", **proof)
            confirmation_ref = "telegram:" + digest(proof)
            if pending.get("context") is not None:
                grant = confirm(disclosure, disclosure_id=pending["disclosure_id"],
                    dimension=dimension, action=action, actor=self.service.actor,
                    confirmation_ref=confirmation_ref,
                    sequence=len(self.service.store.events(identity=self.service.actor)) + 1)
                pending["context"].save(grant)
                pending.setdefault("authorizations", []).append(grant)
                result = None
            else:
                result = self.service.consent(pending["run"], dict(disclosure_id=pending["disclosure_id"],
                    dimension=dimension, action=action, confirmation_ref=confirmation_ref))
            if action in (CANCEL, REVISE):
                del self.pending_consent[parts[1]]
                if pending.get("context") is not None:
                    pending["context"].release(authorizations=tuple(pending.get("authorizations", ())))
                    result = self._profile_result(pending["context"])
                self._send_result(pending["chain"], pending["row_id"], result)
                self._answer(cb, "Request updated")
                return True
            pending["index"] += 1
            if pending["index"] < len(pending["dimensions"]):
                self._send_consent(pending, disclosure)
            else:
                del self.pending_consent[parts[1]]
                if pending.get("context") is not None:
                    pending["context"].release(authorizations=tuple(pending.get("authorizations", ())))
                    result = self._profile_result(pending["context"])
                if (pending.get("context") is None and result.get("disclosure_id") and
                        result["disclosure_id"] != pending["disclosure_id"]):
                    # Execution may discover new limitations. Offer new, bound
                    # callbacks rather than treating earlier consent as current.
                    self._handle_standard_result(pending["chain"], pending["row_id"], result)
                else:
                    self._send_result(pending["chain"], pending["row_id"], result)
            self._answer(cb, "Consent recorded")
            return True
        except Exception as exc:
            logger.warning("Telegram W1 consent failed: %s", type(exc).__name__)
            self._answer(cb, "Consent unavailable")
            return True

    def _answer(self, cb, text):
        self.bot._answer_callback(cb.get("id", ""), text)

    def _offer_selection(self, *, chain, row, chat_id, user_id, inventory,
                         observed, contents, candidates, selection_kind, filename,
                         raw, reduction, source_object=None):
        from w1.api import public
        from w1.snapshot import digest
        token = uuid4().hex
        self.persist(chain, "enumeration", row_id=row, selection_kind=selection_kind,
            inventory=public(inventory), inventory_identity=inventory.identity,
            candidate_entry_ids=[i.entry_id for i in candidates],
            excluded_entry_ids=[i.entry_id for i in inventory.items if i not in candidates],
            reduction=reduction)
        if source_object is not None and getattr(source_object, "parent_id", None):
            adapter_run = source_object.parent_id
            self.persist(chain, "adapter-child-link", row_id=row, adapter_row=inventory.row_id,
                adapter_run_id=adapter_run, adapter_parent_ref=getattr(source_object, "parent_ref", None),
                inventory_identity=inventory.identity)
            self.linked_runs.setdefault(chain, set()).add(adapter_run)
        self.pending_selection[token] = dict(token=token, chain=chain, row_id=row,
            chat_id=chat_id, user_id=user_id, inventory=inventory,
            inventory_identity=inventory.identity, observed=observed,
            contents=contents, candidates=tuple(candidates), selection_kind=selection_kind,
            filename=filename, raw=raw, reduction=reduction, source_object=source_object)
        lines = [f"W1 selection required for {row}", f"Inventory: {inventory.identity}"]
        for i, item in enumerate(candidates, 1):
            lines.append(f"{i}. {item.path} [{item.digest}]")
        lines.append("Choose one entry or explicitly choose all. Nothing is selected yet.")
        buttons = [[{"text": str(i), "callback_data": f"w1sel:{token}:{i}"}]
                   for i in range(1, len(candidates) + 1)]
        if candidates:
            buttons.append([{"text": "Select all", "callback_data": f"w1sel:{token}:{len(candidates)+1}"}])
        self.bot._send(chat_id, "\n".join(lines), keyboard={"inline_keyboard": buttons})

    def _execute_selection(self, pending, choice):
        from w1.adapters.batch_service import save, selection_for
        from w1.adapters.collection import CollectionExclusion, SelectedItem
        from w1.adapters.github import GitHubSelection
        from w1.api import public
        from w1.snapshot import digest
        chain, row, inv = pending["chain"], pending["row_id"], pending["inventory"]
        candidates = pending["candidates"]
        selected_candidates = candidates if choice == len(candidates) + 1 else (candidates[choice - 1],)
        selected_ids = {i.entry_id for i in selected_candidates}
        confirmation_ref = "telegram:" + str(pending["chat_id"]) + ":" + str(pending["user_id"]) + ":" + inv.identity + ":" + pending["token"]
        exclusions = {}
        candidate_ids = {i.entry_id for i in candidates}
        failed_ids = {s.entry_id for s in inv.shortfalls}
        for item in inv.items:
            if item.entry_id in selected_ids or item.entry_id in failed_ids:
                continue
            if item.entry_id in candidate_ids:
                reason = "not selected by Telegram user"
            elif pending["selection_kind"] == "github":
                reason = "existing GitHub extension, ordering, or file-cap reduction"
            else:
                continue
            exclusions[item.path] = reason
        selection = selection_for(inv, {"w1_selection": [i.path for i in selected_candidates],
            "w1_exclusions": exclusions, "w1_confirmation_ref": confirmation_ref})
        if pending["selection_kind"] == "github":
            bound = GitHubSelection(pending["observed"].inventory, selection,
                pending["observed"].invalidation_reason, pending["observed"].observed_revision)
            save(self.service, chain, bound)
            if bound.complete_blockers:
                return self.blocked(chain, row, "; ".join(bound.complete_blockers), profile=None,
                    adapter="GitHubSelection", inventory_identity=inv.identity)
        elif pending["selection_kind"] == "explorer":
            from dataclasses import replace
            package = replace(pending["observed"], unit_selection=selection,
                retrieved_units=tuple(i.entry_id for i in selected_candidates),
                retrieval_completeness="complete", retrieval_reason=None)
            save(self.service, chain, package)
        else:
            save(self.service, chain, pending["observed"])
            save(self.service, chain, selection)
        if any(i.path and i.path.lower().endswith(".move") for i in selected_candidates):
            return self._blocked_move(chain, row, selected_candidates, inv.identity)
        pieces, mapping = [], []
        if pending["selection_kind"] == "github":
            ordered = [i for i in inv.items if i.entry_id in selected_ids]
            from github_loader import MAX_FILES_LIMIT
            ordered = ordered[:MAX_FILES_LIMIT]
            for item in ordered:
                content = pending["contents"].get(item.entry_id)
                if content is None or digest(content) != item.digest:
                    return self.blocked(chain, row, "selected GitHub bytes differ from immutable inventory", profile=None)
                try:
                    text = content.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    return self.blocked(chain, row, "GitHub source is not strict UTF-8", profile=None)
                limited = text[:2000]
                start = sum(len(p) for p in pieces) + (2 if pieces else 0)
                pieces.append(limited)
                mapping.append(dict(entry_id=item.entry_id, path=item.path, digest=item.digest,
                    decoded_chars=len(text), file_chars=len(limited), joined_start=start,
                    joined_end=start + len(limited), reduction="per-file source slice at 2000 characters"))
            joined = "\n\n".join(pieces)[:3000]
            details = dict(adapter="GitHubSelection", inventory_identity=inv.identity,
                revision=public(pending["observed"].inventory.revision), selection=public(selection),
                joined_entry_map=mapping, join_limit=3000, joined_characters=len(joined))
            filename = "telegram-github.sol"
        elif pending["selection_kind"] == "explorer":
            ordered = [i for i in inv.items if i.entry_id in selected_ids]
            for item in ordered:
                content = pending["contents"].get(item.entry_id)
                if content is None or digest(content) != item.digest:
                    return self.blocked(chain, row, "selected Explorer bytes differ from package identity", profile=None)
                try:
                    text = content.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    return self.blocked(chain, row, "Explorer source is not strict UTF-8", profile=None)
                start = sum(len(p) for p in pieces) + (2 if pieces else 0)
                pieces.append(text)
                mapping.append(dict(entry_id=item.entry_id, path=item.path, digest=item.digest,
                    decoded_chars=len(text), joined_start=start, joined_end=start + len(text),
                    reduction="strict UTF-8; Explorer unit preserved"))
            joined = "\n\n".join(pieces)[:5000]
            details = dict(adapter="ExplorerPackage", inventory_identity=inv.identity,
                package_identity=pending["observed"].package_identity,
                explorer_chain=pending["observed"].chain, address=pending["observed"].address,
                provider=pending["observed"].provider, selection=public(selection),
                joined_entry_map=mapping, join_limit=5000, joined_characters=len(joined),
                not_verified=pending["observed"].not_verified)
            filename = pending["filename"]
        else:
            for item in selected_candidates:
                content = pending["contents"].get(item.entry_id)
                if content is None or digest(content) != item.digest:
                    return self.blocked(chain, row, "selected ZIP bytes differ from entry map", profile=None)
                try:
                    text = content.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    return self.blocked(chain, row, "selected ZIP entry is not strict UTF-8", profile=None)
                limited = text[:2000]
                piece = f"// === {item.path} ===\n{limited}"
                start = sum(len(p) for p in pieces) + (2 if pieces else 0)
                pieces.append(piece)
                mapping.append(dict(entry_id=item.entry_id, path=item.path, digest=item.digest,
                    decoded_chars=len(text), file_chars=len(limited), joined_start=start,
                    joined_end=start + len(piece), reduction="UTF-8 strict; file slice at 2000 characters"))
            joined = "\n\n".join(pieces)[:5000]
            details = dict(adapter="ZipInventory", inventory_identity=inv.identity,
                entry_map=public(pending["observed"]), selection=public(selection),
                joined_entry_map=mapping, join_limit=5000, joined_characters=len(joined))
            filename = pending["filename"]
        self.persist(chain, "collection-preparation", row_id=row, **details)
        if not joined:
            return self.blocked(chain, row, "selected collection produced no source text", profile=None, **details)
        prepared = joined[:3000]
        self.persist(chain, "source-reduction", row_id=row, input_entries=mapping,
            pre_audit_source=joined, run_audit_slice_chars=3000,
            run_audit_slice_applied=len(joined) > 3000,
            effective_source=prepared, effective_source_digest=digest(prepared),
            source_reduction=pending["reduction"])
        self.effective(chain, row, "audit", "Standard", **details)
        result = self.service.submit(prepared.encode("utf-8"), filename,
            support_variant=self.support_variant, parent=chain)
        return self._handle_standard_result(chain, row, result)

    def _blocked_move(self, chain, row, items, inventory_identity):
        return self.blocked(chain, row,
            "Unmapped — Move support and a separate language-specific profile table require owner approval",
            profile=None, source_paths=[i.path for i in items], inventory_identity=inventory_identity)

    def github(self, chat_id, url, user_id=None, raw=None):
        row, request = "T05", "GitHub link"
        chain = self.begin(row, raw or url, request, chat_id=chat_id, user_id=user_id,
            parsed_source=url, classification="GitHub link")
        try:
            if user_id is None:
                return self.blocked(chain, row, "Telegram sender identity unavailable for bound selection", profile=None)
            if self.github_provider:
                intake, _ = self.github_provider(self.service, url, None, "K06", {})
            else:
                from w1_ui import github_intake
                intake, _ = github_intake(self.service, url, None, "K06", {})
            inv = intake.selection.inventory
            observed = intake.observed
            from github_loader import SUPPORTED_EXTS, MAX_FILES_LIMIT
            eligible = [i for i in inv.items if i.path and i.path.endswith(SUPPORTED_EXTS)]
            eligible.sort(key=lambda i: "test" in i.path.lower() or "mock" in i.path.lower() or "migration" in i.path.lower())
            candidates = tuple(eligible[:MAX_FILES_LIMIT])
            self._offer_selection(chain=chain, row=row, chat_id=chat_id, user_id=user_id,
                inventory=inv, observed=observed, contents=dict(intake.contents),
                candidates=candidates, selection_kind="github", filename="telegram-github.sol",
                raw=raw or url, reduction="existing GitHub extension/order/file cap; no source trimming at inventory",
                source_object=intake)
        except Exception as exc:
            logger.warning("Telegram W1 GitHub intake failed: %s", type(exc).__name__)
            self.blocked(chain, row, "GitHub intake or immutable revision unavailable", profile=None)

    def zip_document(self, chat_id, user_id, raw, filename, original):
        row = "T04"
        chain = self.begin(row, raw, "ZIP document audit", chat_id=chat_id,
            user_id=user_id, filename=filename, original_digest=__import__("w1.snapshot", fromlist=["digest"]).digest(original))
        self.service.put(chain, original, "telegram-intake")
        try:
            from w1_ui import archive_intake
            intake = archive_intake(self.service, original, {})
            inv = intake.selection.inventory
            candidates = tuple(i for i in inv.items if i.path and i.path.lower().endswith((".sol", ".vy", ".move"))
                               and i.entry_id in dict(intake.contents))
            self._offer_selection(chain=chain, row=row, chat_id=chat_id, user_id=user_id,
                inventory=inv, observed=intake.observed, contents=dict(intake.contents),
                candidates=candidates, selection_kind="zip", filename=filename, raw=raw,
                reduction="Phase 4 ZIP validation/filtering; strict UTF-8; entry slices at 2000; joined source slice at 5000",
                source_object=intake)
        except Exception as exc:
            logger.warning("Telegram W1 ZIP intake failed: %s", type(exc).__name__)
            self.blocked(chain, row, "ZIP intake or entry-map preservation failed", profile=None)

    def direct(self, row, chat_id, user_id, raw, code, filename, *, requested,
               reduction, original=None, profile="Standard"):
        chain = self.begin(row, raw, requested, chat_id=chat_id, user_id=user_id,
            filename=filename, parsed_source=code)
        if profile != "Standard":
            return self.blocked(chain, row, "No qualified Telegram execution context for " + profile, profile=None)
        return self.source(chain, row, raw, code, filename, requested="audit",
            reduction=reduction, original=original)

    def explorer_provider_offer(self, chat_id, address, user_id, raw):
        chain = self.begin("T06", raw, "Explorer address", chat_id=chat_id,
            user_id=user_id, parsed_source=address, classification="Explorer address")
        if user_id is None:
            return self.blocked(chain, "T06", "Telegram sender identity unavailable for provider selection", profile=None)
        available = tuple(name for name, info in CHAIN_EXPLORERS.items() if os.environ.get(info["key_var"]))
        if not available:
            return self.blocked(chain, "T06", "No configured Explorer provider; chain/package identity unavailable", profile=None)
        token = uuid4().hex
        inventory = tuple(dict(name=n, api=CHAIN_EXPLORERS[n]["api"]) for n in available)
        self.persist(chain, "provider-inventory", row_id="T06", providers=inventory,
            address=address, inventory_identity=__import__("w1.snapshot", fromlist=["digest"]).digest(inventory))
        self.pending_selection[token] = dict(token=token, chain=chain, row_id="T06",
            chat_id=chat_id, user_id=user_id, provider_candidates=available,
            address=address, raw=raw, selection_kind="explorer-provider")
        keyboard = {"inline_keyboard": [[{"text": name,
            "callback_data": f"w1provider:{token}:{i}"}] for i, name in enumerate(available, 1)]}
        self.bot._send(chat_id, "T06 provider selection; choose one configured provider. Nothing is selected by default.", keyboard=keyboard)

    def provider_callback(self, cb):
        data = cb.get("data", "")
        parts = data.split(":")
        if len(parts) != 3 or parts[0] != "w1provider":
            return False
        pending = self.pending_selection.get(parts[1])
        if not pending or pending.get("selection_kind") != "explorer-provider" or not self._callback_identity(cb, pending):
            return False
        try:
            index = int(parts[2]) - 1
            if index < 0 or index >= len(pending["provider_candidates"]):
                return False
            provider = pending["provider_candidates"][index]
            del self.pending_selection[parts[1]]
            self.persist(pending["chain"], "provider-selection", row_id="T06",
                provider=provider, address=pending["address"], chat_id=pending["chat_id"],
                user_id=pending["user_id"], confirmation_ref="telegram-provider:" + parts[1])
            self._answer(cb, "Provider selected")
            self._collect_explorer(pending, provider)
            return True
        except Exception as exc:
            logger.warning("Telegram W1 Explorer retrieval failed: %s", type(exc).__name__)
            self._answer(cb, "Provider unavailable")
            self.blocked(pending["chain"], "T06", "Explorer retrieval or package identity unavailable", profile=None)
            return True

    def _collect_explorer(self, pending, provider):
        from w1.adapters.collection import CollectionInventory, CollectionItem
        from w1.adapters.explorer import ExplorerPackage, ProxyBoundary
        from w1.adapters.batch_service import selection_for, save
        from w1.snapshot import digest
        address, chain = pending["address"], pending["chain"]
        observed = self.bot._fetch_chain_code(address, provider=provider, with_identity=True)
        if not observed or not observed.get("source"):
            return self.blocked(chain, "T06", "Selected Explorer provider returned no source", profile=None, provider=provider)
        units = observed.get("units") or (("contract.sol",
            observed.get("original_source", observed["source"]).encode("utf-8")),)
        self.service.put(chain, json.dumps(observed, sort_keys=True,
            default=lambda value: {"bytes_hex": value.hex()}), "explorer-observation")
        for _, content in units:
            self.service.put(chain, content, "explorer-intake")
        items, contents = [], {}
        for index, (path, content) in enumerate(units):
            entry = "explorer:" + str(index)
            items.append(CollectionItem(entry, path, entry, digest(content)))
            contents[entry] = content
        package_identity = digest(dict(chain=provider, address=address, source=observed["source"],
            units=[(path, digest(content)) for path, content in units]))
        inv = CollectionInventory("K14", tuple(items), "Explorer", package_identity, "complete", None)
        candidates = tuple(items)
        selected = selection_for(inv, {"w1_selection": [], "w1_confirmation_ref": None})
        package = ExplorerPackage(provider, address, provider, package_identity,
            observed.get("compiler"), observed.get("compiler_version"), selected, tuple(),
            "unknown", "retrieved units await explicit Telegram selection", ProxyBoundary(
                observed.get("proxy_address"), observed.get("implementation_address"), None,
                ("bytecode correspondence not verified",)), ("bytecode correspondence not verified",))
        save(self.service, chain, package)
        self._offer_selection(chain=chain, row="T06", chat_id=pending["chat_id"],
            user_id=pending["user_id"], inventory=inv, observed=package, contents=contents,
            candidates=candidates, selection_kind="explorer", filename="telegram-explorer.sol",
            raw=pending["raw"], reduction="Explorer extraction; selected source joined; Telegram audit slice at 3000")

    def _answer_selection(self, cb):
        return self._select_callback(cb)

    def _profile_result(self, context):
        delivery = context.delivery
        disclosure = context.disclosure
        return dict(run_id=context.run, disposition=delivery.disposition,
            envelope=__import__("w1.api", fromlist=["public"]).public(delivery.envelope),
            blockers=delivery.blockers,
            disclosure=__import__("w1.api", fromlist=["public"]).public(disclosure),
            disclosure_id=disclosure.identity if disclosure else None,
            profile="AutoPoC", non_claims=__import__("w1.delivery", fromlist=["NON_CLAIMS"]).NON_CLAIMS)

    def autopoc(self, chat_id, code, *, raw, raw_body, user_id):
        from w1.snapshot import digest
        row, filename = "T07", "telegram-poc.sol"
        parsed = raw_body.strip()
        reduction = dict(command_separator="/poc", body_chars=len(raw_body),
            leading_trimmed=len(raw_body) - len(raw_body.lstrip()),
            trailing_trimmed=len(raw_body) - len(raw_body.rstrip()),
            parsed_chars=len(parsed), legacy_poc_input_chars=min(len(parsed), 4000))
        chain = self.begin(row, raw, "/poc", chat_id=chat_id, user_id=user_id,
            command="/poc", command_body=raw_body, parsed_code=parsed,
            reduction=reduction)
        original = parsed.encode("utf-8")
        self.service.put(chain, original, "telegram-intake")
        prepared = parsed[:4000]
        self.persist(chain, "source-reduction", row_id=row, original_digest=digest(original),
            source_reduction=reduction, effective_source=prepared,
            effective_source_digest=digest(prepared))
        self.effective(chain, row, "AutoPoC", "AutoPoC", profile_variant=self.support_variant,
            source_reduction=reduction, source_digest=digest(original),
            effective_source_digest=digest(prepared))
        if len(parsed) < 20:
            return self.blocked(chain, row, "Telegram /poc requires at least 20 code characters", profile="AutoPoC")
        if self.autopoc_factory is None:
            return self.blocked(chain, row,
                "Approved AutoPoC D1–D6 context unavailable; compiler, timeout and target environment remain undeclared",
                profile="AutoPoC", support_variant=self.support_variant)
        try:
            from w1.autopoc import AutoPoCExecutionContext
            context = self.autopoc_factory(self.service, filename, chain)
            if (type(context) is not AutoPoCExecutionContext or context.service is not self.service or
                    context.declaration is not None):
                raise TypeError("fresh explicitly configured AutoPoCExecutionContext required")
            self.service.put(chain, json.dumps(dict(child_context=type(context).__name__, row_id=row)))
            from orchestrator import dispatch_analysis
            dispatch_analysis(prepared, analysis_type="autopoc", execution_context=context)
            if context.outcome is None:
                raise ValueError("AutoPoC profile did not finalize its own evidence")
            context.release()
            disclosure = context.disclosure
            if disclosure is not None:
                token = uuid4().hex
                dimensions = tuple(d for d, needed in (("source", disclosure.source_limited),
                    ("profile", disclosure.profile_limited)) if needed)
                pending = dict(token=token, chain=chain, row_id=row, run=context.run,
                    disclosure_id=disclosure.identity, disclosure=disclosure,
                    dimensions=dimensions, index=0, context=context,
                    chat_id=chat_id, user_id=user_id, authorizations=[])
                self.pending_consent[token] = pending
                self.persist(chain, "consent-offered", row_id=row, run_id=context.run,
                    disclosure_id=disclosure.identity, dimensions=dimensions,
                    chat_id=chat_id, user_id=user_id)
                self._send_consent(pending, disclosure)
            result = self._profile_result(context)
            self.persist(chain, "child-link", row_id=row, child_run_id=context.run)
            self._send_result(chain, row, result)
            return result
        except Exception as exc:
            logger.warning("Telegram W1 AutoPoC failed: %s", type(exc).__name__)
            return self.blocked(chain, row, "Approved AutoPoC execution or evidence preservation failed", profile="AutoPoC")


class TelegramNotifier:
    def __init__(self, token: str = "", chat_id: str = ""):
        self.token = token or os.environ.get("TELEGRAM_BOT_TOKEN", "")
        self.chat_id = chat_id or os.environ.get("TELEGRAM_CHAT_ID", "")
        self.base = f"https://api.telegram.org/bot{self.token}"

    def enabled(self) -> bool:
        return bool(self.token and self.chat_id and HAS_REQUESTS)

    def send(self, text: str, parse_mode: str = "Markdown") -> bool:
        if not self.enabled():
            return False
        try:
            resp = requests.post(f"{self.base}/sendMessage", json={
                "chat_id": self.chat_id, "text": text[:4000],
                "parse_mode": parse_mode, "disable_web_page_preview": True,
            }, timeout=10)
            return resp.status_code == 200
        except Exception:
            return False

    def send_report(self, contract_name: str, summary: str, findings_count: int,
                    report_link: str = "") -> bool:
        msg = (
            f"🔍 *Audit Complete*\n"
            f"Contract: `{contract_name}`\n"
            f"Findings: {findings_count}\n"
            f"Summary: {summary[:200]}"
        )
        if report_link:
            msg += f"\n[Full Report]({report_link})"
        return self.send(msg)


class TelegramBot:
    def __init__(self, token: str = "", execution_context=None):
        self.token = token or os.environ.get("TELEGRAM_BOT_TOKEN", "")
        self.base = f"https://api.telegram.org/bot{self.token}"
        self._running = False
        self._offset = 0
        self._thread: threading.Thread = None
        self._monitor_thread: threading.Thread = None
        self._pool = ThreadPoolExecutor(max_workers=MAX_WORKERS)

        self._processing: set = set()
        self._processing_lock = threading.Lock()
        self._rate_limiter = RateLimiter(max_requests=5, window=60)
        self._w1_context = execution_context
        if execution_context is not None:
            if not isinstance(execution_context, TelegramExecutionContext):
                raise TypeError("Telegram W1 requires an explicit TelegramExecutionContext")
            execution_context.attach(self)

    # ── Typing indicator ────────────────────────────────────────
    def _send_action(self, chat_id: int, action: str = "typing"):
        try:
            requests.post(f"{self.base}/sendChatAction", json={
                "chat_id": chat_id, "action": action,
            }, timeout=3)
        except Exception:
            pass

    # ── Inline keyboards ────────────────────────────────────────
    def _main_keyboard(self):
        return {
            "inline_keyboard": [
                [{"text": "🔍 Code Audit", "callback_data": "audit_help"}],
                [{"text": "🔬 Auto-PoC Audit", "callback_data": "poc_help"}],
                [{"text": "⛽ Gas Analysis", "callback_data": "gas_help"}],
                [{"text": "📊 Status", "callback_data": "status"}],
                [{"text": "📄 PDF Report", "callback_data": "pdf_help"}],
                [{"text": "🌐 Web UI", "url": WEB_UI_URL}],
                [{"text": "📊 Statistics", "callback_data": "stats"}],
                [{"text": "🌍 Report Language", "callback_data": "lang"}],
                [{"text": "❓ Help", "callback_data": "help"}],
            ]
        }



    def _processing_keyboard(self, chat_id: int):
        return {
            "inline_keyboard": [
                [{"text": "⏳ Processing...", "callback_data": "noop"}],
            ]
        }

    # ── Sending ─────────────────────────────────────────────────
    def _send(self, chat_id: int, text: str, keyboard: dict = None, parse_mode: str = ""):
        if not HAS_REQUESTS:
            return
        payload = {
            "chat_id": chat_id, "text": text[:4000],
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if keyboard:
            payload["reply_markup"] = json.dumps(keyboard)
        try:
            requests.post(f"{self.base}/sendMessage", json=payload, timeout=5)
        except Exception:
            pass

    def _send_document(self, chat_id: int, file_path: str, caption: str = ""):
        if not HAS_REQUESTS:
            return
        try:
            with open(file_path, "rb") as f:
                requests.post(f"{self.base}/sendDocument", data={
                    "chat_id": chat_id, "caption": caption[:200],
                }, files={"document": f}, timeout=60)
        except Exception as e:
            logger.warning(f"sendDocument failed: {e}")

    def _edit_message(self, chat_id: int, msg_id: int, text: str, keyboard: dict = None, parse_mode: str = ""):
        payload = {
            "chat_id": chat_id, "message_id": msg_id,
            "text": text[:4000],
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if keyboard:
            payload["reply_markup"] = json.dumps(keyboard)
        try:
            requests.post(f"{self.base}/editMessageText", json=payload, timeout=5)
        except Exception:
            pass

    def _answer_callback(self, cb_id: str, text: str = ""):
        try:
            requests.post(f"{self.base}/answerCallbackQuery", json={
                "callback_query_id": cb_id, "text": text[:200], "show_alert": False,
            }, timeout=3)
        except Exception:
            pass

    # ── Background worker ───────────────────────────────────────
    def _dispatch(self, fn, chat_id: int, *args, **kwargs):
        def _wrapper():
            key = (chat_id, id(fn))
            with self._processing_lock:
                self._processing.add(key)
            self._send_action(chat_id)
            try:
                fn(chat_id, *args, **kwargs)
            except Exception as e:
                logger.warning(f"Background error: {e}")
                try:
                    self._send(chat_id, f"❌ Error: {e}")
                except Exception:
                    pass
            finally:
                with self._processing_lock:
                    self._processing.discard(key)
        self._pool.submit(_wrapper)

    # ── Stats ───────────────────────────────────────────────────
    def _load_stats(self):
        try:
            if os.path.exists(STATS_FILE):
                with open(STATS_FILE, "r", encoding="utf-8") as f:
                    return json.load(f)
        except Exception:
            pass
        return {"total_audits": 0, "total_gas": 0, "total_pdf": 0, "users": {}, "findings": {}}

    def _save_stats(self, stats: dict):
        try:
            with open(STATS_FILE, "w", encoding="utf-8") as f:
                json.dump(stats, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _track(self, chat_id: int, action: str, findings_count: int = 0):
        # Generic per-action accounting (M16 remediation): any action id
        # (including "autopoc") is accepted - the previous fixed
        # {audits,gas,pdf} dict threw KeyError AFTER the work had already
        # succeeded, surfacing a bogus error to the user.
        with _stats_lock:
            stats = self._load_stats()
            if action == "audit":
                stats["total_audits"] = stats.get("total_audits", 0) + 1
            elif action == "gas":
                stats["total_gas"] = stats.get("total_gas", 0) + 1
            elif action == "pdf":
                stats["total_pdf"] = stats.get("total_pdf", 0) + 1
            uid = str(chat_id)
            user_stats = stats["users"].setdefault(uid, {})
            user_stats[action] = user_stats.get(action, 0) + 1
            self._save_stats(stats)

    # ── Multi-chain explorer ────────────────────────────────────
    def _fetch_chain_code(self, address: str, provider=None, with_identity=False):
        providers = ((provider, CHAIN_EXPLORERS[provider]),) if provider in CHAIN_EXPLORERS else tuple(CHAIN_EXPLORERS.items())
        for chain, info in providers:
            apikey = os.environ.get(info["key_var"], "")
            if not apikey:
                continue
            try:
                resp = requests.get(info["api"], params={
                    "module": "contract", "action": "getsourcecode",
                    "address": address, "apikey": apikey,
                }, timeout=15)
                data = resp.json()
                if data.get("status") != "1":
                    continue
                result = data["result"][0]
                src = result.get("SourceCode", "")
                units = []
                if src.startswith("{"):
                    try:
                        meta = json.loads(src)
                        sources = meta.get("sources", {})
                        units = [(path, value.get("content", "").encode("utf-8"))
                                 for path, value in sources.items() if isinstance(value, dict)]
                        src = "\n\n".join(v.get("content", "") for v in sources.values()
                                           if isinstance(v, dict)) or src
                    except Exception:
                        pass
                if src.strip():
                    limited = src[:5000]
                    if with_identity:
                        return dict(source=limited, original_source=src, units=tuple(units),
                            provider=chain, chain=chain, address=address,
                            package_identity=result.get("ContractName"),
                            compiler=result.get("CompilerVersion"),
                            compiler_version=result.get("CompilerVersion"),
                            proxy_address=result.get("Proxy"),
                            implementation_address=result.get("Implementation"),
                            reduction={"source_chars": len(src), "retained_chars": len(limited),
                                       "slice": "Telegram Explorer source slice at 5000 characters"})
                    return limited
            except Exception:
                continue
        return ""

    # ── Zip extractor ───────────────────────────────────────────
    MAX_ZIP_FILE_SIZE = 2 * 1024 * 1024

    def _extract_zip(self, file_path: str) -> str:
        combined = []
        try:
            with zipfile.ZipFile(file_path, "r") as z:
                for name in z.namelist():
                    ext = os.path.splitext(name)[1].lower()
                    if ext in SOURCE_EXTS:
                        info = z.getinfo(name)
                        if info.file_size > self.MAX_ZIP_FILE_SIZE:
                            logger.warning(f"Skipping {name} — {info.file_size} bytes exceeds limit")
                            continue
                        try:
                            content = z.read(name).decode("utf-8", errors="replace")[:2000]
                            combined.append(f"// === {name} ===\n{content}")
                        except Exception:
                            pass
            return "\n\n".join(combined)[:5000]
        except Exception:
            return ""

    # ── Message handler ─────────────────────────────────────────
    def _handle_message(self, text: str, chat_id: int, msg_id: int = None, user_id: int = None):
        if not self._rate_limiter.allow(chat_id):
            self._send(chat_id, "⏳ Please wait a moment before sending another request.")
            return
        text_stripped = text.strip().lower()
        cmd = text_stripped.split()[0] if text_stripped else ""

        if cmd in ("/start", "/help", "help"):
            self._send(chat_id,
                "🤖 *Smart Contract Auditor Bot*\n\n"
                "📝 Send smart contract code for auditing, a GitHub link, or upload a file.\n"
                "Quick commands:\n"
                "`/audit <code>` — Standard Audit\n"
                "`/poc <code>` — Auto-PoC Audit (validates Critical findings)\n"
                "`/gas <code>` — Gas Analysis\n"
                "`/pdf <code>` — PDF Report\n"
                "`/lang` — Change report language\n"
                "`/status` — System Status",
                keyboard=self._main_keyboard(), parse_mode="Markdown")
            return

        if cmd == "/status":
            self._cmd_status(chat_id, msg_id)
            return

        if cmd == "/stats":
            self._dispatch(self._cmd_stats, chat_id)
            return

        if cmd == "/diff":
            parts = text[5:].strip().split("|")
            if len(parts) < 2:
                self._send(chat_id, "Send the two contracts separated by |\n`/diff contract1 code | contract2 code`")
                return
            self._dispatch(self._cmd_diff, chat_id, parts[0].strip(), parts[1].strip())
            return

        if cmd == "/audit":
            raw_body = text[re.search(r"\S+", text).end():] if self._w1_context is not None else text[6:]
            code = raw_body.strip()
            if len(code) < 20:
                self._send(chat_id, "Send the code after /audit:\n`/audit pragma solidity ^0.8.0; ...`")
                return
            w1_call = None
            if self._w1_context is not None:
                w1_call = dict(row="T01", raw=text, requested="/audit", user_id=user_id,
                    raw_body=raw_body, code=code, filename="telegram-audit.sol",
                    reduction=dict(command_separator="/audit", body_chars=len(raw_body),
                        leading_trimmed=len(raw_body) - len(raw_body.lstrip()),
                        trailing_trimmed=len(raw_body) - len(raw_body.rstrip()),
                        parsed_chars=len(code), source_slice_chars=min(len(code), 3000)))
            if w1_call is None:
                self._dispatch(self._run_audit, chat_id, code)
            else:
                self._dispatch(self._run_audit, chat_id, code, w1_call=w1_call)
            return

        if cmd == "/poc":
            raw_body = text[re.search(r"\S+", text).end():] if self._w1_context is not None else text[4:]
            code = raw_body.strip()
            if len(code) < 20:
                self._send(chat_id, "Send the code after /poc:\n`/poc pragma solidity ^0.8.0; ...`")
                return
            if self._w1_context is not None:
                self._dispatch(self._run_poc, chat_id, code,
                    w1_call=dict(raw=text, raw_body=raw_body, user_id=user_id))
            else:
                self._dispatch(self._run_poc, chat_id, code)
            return

        if cmd == "/gas":
            code = text[4:].strip()
            if len(code) < 20:
                self._send(chat_id, "Send the code after /gas:\n`/gas pragma solidity ...`")
                return
            self._dispatch(self._run_gas, chat_id, code)
            return

        if cmd == "/pdf":
            code = text[4:].strip()
            if len(code) < 20:
                self._send(chat_id, "Send the code after /pdf:\n`/pdf pragma solidity ...`")
                return
            self._dispatch(self._run_pdf, chat_id, code)
            return

        m = GITHUB_RE.search(text)
        if m:
            if self._w1_context is not None:
                self._dispatch(self._handle_github, chat_id, m.group(0), user_id, text)
            else:
                self._dispatch(self._handle_github, chat_id, m.group(0))
            return

        addr = ADDRESS_RE.search(text)
        if addr and len(text) < 50:
            if self._w1_context is not None:
                self._dispatch(self._handle_address, chat_id, addr.group(0), user_id, text)
            else:
                self._dispatch(self._handle_address, chat_id, addr.group(0))
            return

        if len(text) > 30:
            w1_call = None if self._w1_context is None else dict(row="T02", raw=text,
                requested="generic free text", user_id=user_id, raw_body=text,
                code=text, filename="telegram-message.sol",
                reduction=dict(command_separator=None, source_trim="none", source_slice_chars=min(len(text), 3000),
                    classification="generic free text", body_boundary="whole message"))
            if w1_call is None:
                self._dispatch(self._run_audit, chat_id, text)
            else:
                self._dispatch(self._run_audit, chat_id, text, w1_call=w1_call)
        else:
            self._send(chat_id, "Send a longer code, or use /help", keyboard=self._main_keyboard())

    def _handle_callback(self, cb):
        cb_id = cb["id"]
        data = cb.get("data", "")
        chat_id = cb["message"]["chat"]["id"]
        msg_id = cb["message"]["message_id"]

        if self._w1_context is not None:
            data = cb.get("data", "")
            if data.startswith(("w1sel:", "w1cons:")):
                if self._w1_context.handle_callback(cb):
                    return
            elif data.startswith("w1provider:"):
                if self._w1_context.provider_callback(cb):
                    return

        if data == "audit_help":
            self._answer_callback(cb_id, "Send the contract code")
            self._edit_message(chat_id, msg_id,
                "🔍 Send the code directly, or upload a .sol/.vy/.move/.clsp file\nOr use /audit <code>")
        elif data == "gas_help":
            self._answer_callback(cb_id, "Gas Analysis")
            self._edit_message(chat_id, msg_id, "⛽ Send the code or use /gas <code>")
        elif data == "pdf_help":
            self._answer_callback(cb_id, "PDF Report")
            self._edit_message(chat_id, msg_id, "📄 Send the code or use /pdf <code>")
        elif data == "status":
            self._answer_callback(cb_id, "Checking status")
            self._cmd_status(chat_id, msg_id)
        elif data == "back":
            self._answer_callback(cb_id, "Back")
            self._edit_message(chat_id, msg_id, "Main menu:", keyboard=self._main_keyboard())
        elif data == "lang":
            self._answer_callback(cb_id, "Language selection disabled")
            self._edit_message(chat_id, msg_id, "Only English is supported", keyboard=self._main_keyboard())
        elif data == "stats":
            self._answer_callback(cb_id, "Loading statistics")
            self._dispatch(self._cmd_stats, chat_id)
        elif data == "poc_help":
            self._answer_callback(cb_id, "Auto-PoC Audit")
            self._send(chat_id,
                "🔬 *Auto-PoC Audit:*\n\n"
                "Analyzes code + validates Critical findings with Foundry test generation.\n\n"
                "Send code directly, or use:\n/poc <code>\n\n"
                "📎 Or upload a .sol file",
                keyboard=self._main_keyboard())
        elif data == "help":
            self._answer_callback(cb_id, "Help menu")
            self._send(chat_id,
                "🤖 *Commands:*\n\n"
                "`/audit <code>` — Code Audit\n"
                "`/poc <code>` — Auto-PoC Audit\n"
                "`/gas <code>` — Gas Analysis\n"
                "`/pdf <code>` — PDF Report\n"
                "`/lang` — Change Language\n"
                "`/status` — System Status\n\n"
                "📎 Send a GitHub link\n"
                "📎 Upload a smart contract file",
                keyboard=self._main_keyboard(), parse_mode="Markdown")
        else:
            self._answer_callback(cb_id)

    def _handle_document(self, doc, chat_id: int, user_id: int = None):
        if not self._rate_limiter.allow(chat_id):
            self._send(chat_id, "⏳ Please wait a moment before sending another request.")
            return
        file_id = doc.get("file_id", "")
        file_name = doc.get("file_name", "contract.sol")
        ext = os.path.splitext(file_name)[1].lower()
        if not file_id:
            return
        try:
            resp = requests.get(f"{self.base}/getFile?file_id={file_id}", timeout=10)
            if resp.status_code != 200:
                return
            file_path = resp.json().get("result", {}).get("file_path", "")
            if not file_path:
                return
            dl = requests.get(f"https://api.telegram.org/file/bot{self.token}/{file_path}", timeout=30)
            if dl.status_code != 200:
                return
            if self._w1_context is not None:
                original = dl.content
                raw = dict(file_name=file_name, file_size=doc.get("file_size"),
                    file_unique_id=doc.get("file_unique_id"))
                if ext == ".zip":
                    self._w1_context.zip_document(chat_id, user_id, raw, file_name, original)
                    return
                from w1.snapshot import digest
                chain = self._w1_context.begin("T03", raw, "non-ZIP document audit",
                    chat_id=chat_id, user_id=user_id, filename=file_name,
                    extension=ext, downloaded_digest=digest(original), byte_count=len(original))
                if ext == ".move":
                    self._w1_context.effective(chain, "T03", "blocked Move source", None,
                        filename=file_name, source_digest=digest(original))
                    self._w1_context.service.put(chain, original, "blocked-intake")
                    self._w1_context._blocked_move(chain, "T03", (type("PathItem", (), {"path": file_name})(),), None)
                    return
                try:
                    decoded = original.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    self._w1_context.service.put(chain, original, "blocked-intake")
                    self._w1_context.blocked(chain, "T03", "document bytes are not valid strict UTF-8", profile="Standard",
                        source_digest=digest(original), byte_count=len(original))
                    return
                effective = decoded[:5000]
                reduction = dict(byte_count=len(original), decoded_chars=len(decoded), retained_chars=len(effective),
                    encoding="strict UTF-8", source_slice_chars=5000, source_slice_applied=len(decoded) > 5000)
                self._w1_context.source(chain, "T03", raw, effective, file_name,
                    requested="non-ZIP document audit", reduction=reduction, original=original)
                return
            tmp = tempfile.NamedTemporaryFile(suffix=ext, delete=False)
            tmp.write(dl.content)
            tmp.close()
            if ext == ".zip":
                code = self._extract_zip(tmp.name)
                if not code:
                    self._send(chat_id, "❌ No smart contract files found in the zip")
                    os.unlink(tmp.name)
                    return
                self._send(chat_id, f"📦 Extracted {code.count('// ===')} files from `{file_name}`\n🔄 Analyzing...")
            else:
                code = dl.text[:5000]
                self._send(chat_id, f"📄 Received `{file_name}`\n🔄 Analyzing...")
            os.unlink(tmp.name)
            self._dispatch(self._run_audit, chat_id, code)
        except Exception as e:
            # Never log the raw exception text: requests errors embed the full
            # URL, which contains the bot token (…/file/bot<TOKEN>/…).
            logger.warning("File download failed: %s", type(e).__name__)

    def _handle_github(self, chat_id: int, url: str, user_id: int = None, raw: str = None):
        if self._w1_context is not None:
            self._w1_context.github(chat_id, url, user_id, raw)
            return
        self._send(chat_id, f"🔄 Downloading `{url}`...")
        try:
            from github_loader import extract_repo_info, get_all_sol_files
            owner, repo = extract_repo_info(url)
            if not owner or not repo:
                self._send(chat_id, "❌ Invalid link")
                return
            files = get_all_sol_files(owner, repo)
            if not files:
                self._send(chat_id, "❌ No Solidity files found")
                return
            all_code = "\n\n".join(f["code"][:2000] for f in files[:5])[:3000]
            self._send(chat_id, f"📦 {len(files)} files\n🔄 Analyzing...")
            self._dispatch(self._run_audit, chat_id, all_code)
        except Exception as e:
            self._send(chat_id, f"❌ {e}")

    # ── Commands ────────────────────────────────────────────────
    def _cmd_status(self, chat_id: int, msg_id: int = None):
        openrouter_key = bool(os.environ.get("OPENROUTER_API_KEY"))
        with self._processing_lock:
            qsize = len(self._processing)
        status = (
            f"*🤖 System Status*\n\n"
            f"✅ Bot active\n"
            f"🔑 OpenRouter: {'✅' if openrouter_key else '❌'}\n"
            f"📊 Processing: {qsize}\n"
            f"🌐 [Web UI]({WEB_UI_URL})"
        )
        if msg_id:
            self._edit_message(chat_id, msg_id, status, keyboard=self._main_keyboard(), parse_mode="Markdown")
        else:
            self._send(chat_id, status, keyboard=self._main_keyboard(), parse_mode="Markdown")

    def _cmd_stats(self, chat_id: int, msg_id: int = None):
        self._send_action(chat_id)
        stats = self._load_stats()
        top_findings = sorted(stats.get("findings", {}).items(), key=lambda x: -x[1])[:5]
        top_str = "\n".join(f"  • {k}: {v}" for k, v in top_findings) if top_findings else "  (none)"
        unique_users = len(stats.get("users", {}))
        text = (
            f"*📊 Bot Statistics*\n\n"
            f"🔍 Total Audits: {stats['total_audits']}\n"
            f"⛽ Gas Analyses: {stats['total_gas']}\n"
            f"📄 PDF Reports: {stats['total_pdf']}\n"
            f"👥 Unique Users: {unique_users}\n\n"
            f"*Top Findings:*\n{top_str}"
        )
        if msg_id:
            self._edit_message(chat_id, msg_id, text, keyboard=self._main_keyboard(), parse_mode="Markdown")
        else:
            self._send(chat_id, text, keyboard=self._main_keyboard(), parse_mode="Markdown")

    def _cmd_diff(self, chat_id: int, code1: str, code2: str):
        self._send(chat_id, "🔄 Comparing...")
        self._send_action(chat_id)
        lines1 = code1.splitlines(keepends=True)
        lines2 = code2.splitlines(keepends=True)
        diff = list(unified_diff(lines1, lines2, fromfile="contract1", tofile="contract2", n=3))
        if not diff:
            self._send(chat_id, "✅ Both contracts are identical")
            return
        diff_text = "".join(diff)[:3500]
        self._send(chat_id, f"*📋 Diff Result:*\n```diff\n{diff_text}\n```", parse_mode="Markdown")

    def _handle_address(self, chat_id: int, address: str, user_id: int = None, raw: str = None):
        if self._w1_context is not None:
            self._w1_context.explorer_provider_offer(chat_id, address, user_id, raw or address)
            return
        self._send(chat_id, f"🔄 Fetching code from `{address}`...")
        self._send_action(chat_id)
        code = self._fetch_chain_code(address)
        if not code:
            chains = ", ".join(c.replace("scan","") for c in CHAIN_EXPLORERS)
            self._send(chat_id, f"❌ Could not fetch the code. Make sure:\n1. The address is correct\n2. The API key is set in the environment for any of: {chains}")
            return
        self._send(chat_id, f"✅ Code fetched ({len(code)} chars)\n🔄 Analyzing...")
        self._run_audit(chat_id, code)

    def _run_audit(self, chat_id: int, code: str, w1_call=None):
        if self._w1_context is not None and w1_call is not None:
            chain = self._w1_context.begin(w1_call["row"], w1_call["raw"], w1_call["requested"],
                chat_id=chat_id, user_id=w1_call.get("user_id"), command=w1_call.get("requested"),
                command_body=w1_call.get("raw_body"), parsed_code=w1_call.get("code"),
                reduction=w1_call.get("reduction"), classification=w1_call.get("reduction", {}).get("classification"))
            self._w1_context.source(chain, w1_call["row"], w1_call["raw"], code,
                w1_call["filename"], requested="audit", reduction=w1_call["reduction"])
            return
        try:
            from agents import analyze_code
        except Exception as e:
            self._send(chat_id, f"❌ Failed to load analysis engine: {e}")
            return
        dots = ["🔄 Auditing", "🔄 Auditing.", "🔄 Auditing..", "🔄 Auditing..."]
        msg_id = None
        import itertools
        spinner = itertools.cycle(dots)
        stop = threading.Event()
        def progress():
            while not stop.is_set():
                t = next(spinner)
                self._send_action(chat_id)
                stop.wait(4)
        p = threading.Thread(target=progress, daemon=True)
        p.start()
        try:
            result = analyze_code(code[:3000])
            self._send(chat_id, f"*🔍 Audit Result:*\n\n{result[:3500]}")
            self._track(chat_id, "audit")
        except Exception as e:
            logger.exception("Audit failed")
            self._send(chat_id, f"❌ Audit failed: {e}")
        finally:
            stop.set()

    def _run_poc(self, chat_id: int, code: str, w1_call=None):
        if self._w1_context is not None and w1_call is not None:
            self._w1_context.autopoc(chat_id, code, **w1_call)
            return
        from orchestrator import dispatch_analysis
        dots = ["🔬 Auto-PoC Audit", "🔬 Auto-PoC Audit.", "🔬 Auto-PoC Audit..", "🔬 Auto-PoC Audit..."]
        stop = threading.Event()
        spinner = itertools.cycle(dots)
        def progress():
            while not stop.is_set():
                self._send_action(chat_id)
                stop.wait(4)
        p = threading.Thread(target=progress, daemon=True)
        p.start()
        try:
            result = dispatch_analysis(code[:4000], analysis_type="autopoc")
            self._send(chat_id, f"*🔬 Auto-PoC Audit Result:*\n\n{result[:3500]}")
            self._track(chat_id, "autopoc")
        finally:
            stop.set()

    def _run_gas(self, chat_id: int, code: str):
        from gas_analysis import analyze_gas
        dots = ["⛽ Gas Analysis", "⛽ Gas Analysis.", "⛽ Gas Analysis..", "⛽ Gas Analysis..."]
        stop = threading.Event()
        spinner = itertools.cycle(dots)
        def progress():
            while not stop.is_set():
                self._send_action(chat_id)
                stop.wait(4)
        p = threading.Thread(target=progress, daemon=True)
        p.start()
        try:
            self._send_action(chat_id)
            result = analyze_gas(code[:3000])
            self._send(chat_id, f"*⛽ Gas Analysis:*\n\n{result[:3500]}")
            self._track(chat_id, "gas")
        finally:
            stop.set()

    # ── Polling ─────────────────────────────────────────────────
    def _poll(self):
        backoff = 0
        while self._running:
            try:
                resp = requests.get(f"{self.base}/getUpdates", params={
                    "offset": self._offset, "timeout": 30,
                }, timeout=35)
                if resp.status_code != 200:
                    # Throttle EVERY failure path (M20 remediation): a
                    # revoked token (401) or rate limiting (429) used to
                    # turn the poller into a hot request hammer.
                    retry_after = resp.headers.get("Retry-After")
                    try:
                        delay = float(retry_after)
                    except (TypeError, ValueError):
                        delay = min(30, 2 ** backoff) if backoff else 2
                    time.sleep(max(1.0, delay))
                    backoff = min(backoff + 1, 5)
                    continue
                backoff = 0
                for update in resp.json().get("result", []):
                    self._offset = update["update_id"] + 1
                    cb = update.get("callback_query")
                    if cb:
                        self._handle_callback(cb)
                        continue
                    msg = update.get("message", {})
                    chat_id = msg.get("chat", {}).get("id")
                    user_id = msg.get("from", {}).get("id")
                    text = msg.get("text", "")
                    doc = msg.get("document")
                    if doc and chat_id:
                        self._handle_document(doc, chat_id, user_id)
                    elif text and chat_id:
                        self._handle_message(text, chat_id, msg.get("message_id"), user_id)
            except Exception:
                # Failures were previously swallowed invisibly (M20
                # remediation): log the full traceback, then cool down.
                logger.exception("telegram poll failed")
                time.sleep(5)

    # ── Lifecycle ───────────────────────────────────────────────
    def start(self, start_monitor: bool = False):
        if self._thread is not None and self._thread.is_alive():
            logger.warning("Telegram bot already running")
            return
        if not self.token or not HAS_REQUESTS:
            logger.warning("Telegram bot not configured")
            return
        self._running = True
        self._notifiers = []
        self._thread = threading.Thread(target=self._poll, daemon=True)
        self._thread.start()
        logger.info("Telegram bot started")

    def stop(self):
        self._running = False
        self._pool.shutdown(wait=False)


_NOTIFIER = TelegramNotifier()
_BOT = TelegramBot()


def get_notifier() -> TelegramNotifier:
    return _NOTIFIER


def get_bot() -> TelegramBot:
    return _BOT
