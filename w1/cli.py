"""Invocation-local CLI accounting. No deployment, identity or policy defaults.

The existing terminal is unchanged without explicit CLIExecutionContext injection.
Adapter K row identifiers below describe reused intake mechanics only; the I/FQ
row on each independent chain is the accountability identity, never K evidence.
"""
import json
from pathlib import Path
import re
from uuid import uuid4

from .api import public
from .adapters.batch_service import save, selection_for
from .adapters.collection import CollectionInventory, CollectionItem
from .adapters.github import GitHubSelection
from .consent import CANCEL, REVISE, confirm
from .delivery import NON_CLAIMS
from .registry import draft_registry
from .snapshot import digest, source_bytes

MARKER = 'W1-CLI: '
PROFILES = {'audit': 'Standard', 'multi': 'Multi', 'hierarchical': 'Hierarchical',
            'autopoc': 'AutoPoC', 'parallel': 'Parallel', 'critique': None, 'move': None}


def classify(value):
    """Classification is metadata; it never redirects a CLI source into a row."""
    if re.fullmatch(r'https://github\.com/[^/\s]+/[^\s]+', value):
        return 'GitHub link'
    if re.fullmatch(r'0x[0-9a-fA-F]{40}', value):
        return 'Explorer address'
    return 'generic text'


def qualified_excerpt(record, disclosure_ref, limit=2000):
    """Limit report text only; material labels and full-disclosure link survive."""
    result = record['result']
    envelope = result.get('envelope')
    metadata = dict(row_id=record['row_id'], disposition=result['disposition'],
        non_claims=NON_CLAIMS, full_disclosure_ref=disclosure_ref,
        blockers=result.get('blockers', ()), disclosure=result.get('disclosure'),
        disclosure_id=result.get('disclosure_id'))
    if envelope:
        metadata['material_labels'] = {k: v for k, v in envelope.items()
            if k not in ('report', 'analytical_findings', 'analytical_conclusions')}
    body = (envelope.get('report') or '') if envelope else ''
    return MARKER + json.dumps(metadata, sort_keys=True) + '\n\n' + body[:limit]


class CLIExecutionContext:
    """Supply an authenticated W1 service and explicit AutoPoC factory if needed.

    github_provider(service, url, token) may supply a Phase 4 GitHubSelection
    plus original entry-id -> bytes. Default acquisition reuses Phase 4B2.
    factories(profile, service, path) must return a fresh approved context.
    Terminal input uses raw input, because cli_display.prompt_input strips it.
    """
    def __init__(self, service, *, read=None, write=None, factories=None, github_provider=None,
                 support_variant=None):
        self.service = service
        self.read = read or input
        self.write = write or print
        self.factories = dict(factories or {})
        self.github_provider = github_provider
        self.support_variant = support_variant
        self.records = []

    def persist(self, chain, kind, **data):
        record = dict(cli_schema=1, chain_id=chain, kind=kind, **data)
        ref = self.service.put(chain, json.dumps(record, sort_keys=True))
        if not self.service.check(self.service.refs(chain)).valid:
            raise OSError('CLI evidence unavailable')
        self.records.append(record)
        return ref

    def begin(self, raw, requested, **parsed):
        chain = uuid4().hex
        self.persist(chain, 'command', raw=raw, parsed=parsed,
                     requested_dispatch=requested, source_reduction='none at command separation',
                     lexical_capture='argv tokens; shell quoting unavailable' if isinstance(raw, tuple)
                     else 'exact terminal text')
        return chain

    def blocked(self, chain, row, reason, **extra):
        return self.finish(chain, row, dict(disposition='WITHHELD', envelope=None,
                           blockers=[reason], **extra))

    def finish(self, chain, row, result):
        record = dict(row_id=row, result=result, non_claims=NON_CLAIMS,
                      operational_approval=False, evidence_verified=False)
        ref = self.persist(chain, 'result', **record)
        refs = self.service.refs(chain)
        if result.get('run_id'):
            refs += self.service.refs(result['run_id'])
        if not self.service.check(refs).valid:
            raise OSError('CLI/child delivery dependencies unavailable')
        text = qualified_excerpt(record, ref)
        # The prefix and disclosure reference precede any substantive excerpt.
        self.write(text)
        return result

    def inventory(self, chain, inventory, contents, *, choice=None, candidates=None):
        save(self.service, chain, inventory)
        for content in contents.values():
            self.service.put(chain, content, 'intake')
        self.write('Inventory ' + inventory.identity)
        candidates = inventory.items if candidates is None else tuple(candidates)
        for index, item in enumerate(candidates, 1):
            self.write(f'{index}: {item.path} [{item.digest}]')
        omitted = [i.path for i in inventory.items if i not in candidates]
        if omitted:
            self.write('Inventory entries outside these candidates (extension/order/file-cap policy): ' + json.dumps(omitted))
        raw = self.read('Type N INVENTORY_ID, or 0 INVENTORY_ID for all (empty cancels): ')
        self.persist(chain, 'selection-input', raw=raw, inventory_identity=inventory.identity)
        parts = raw.split()
        if len(parts) != 2 or parts[1] != inventory.identity:
            raise ValueError('selection absent or stale; nothing selected')
        n = int(parts[0])
        if not candidates or n < 0 or n > len(candidates) or (choice is not None and n != choice):
            raise ValueError('selection differs from requested index')
        chosen = candidates if n == 0 else (candidates[n-1],)
        if any(i.entry_id not in contents or digest(contents[i.entry_id]) != i.digest for i in chosen):
            raise ValueError('selected original bytes differ from enumerated content identity')
        selected = selection_for(inventory, dict(w1_selection=[i.path for i in chosen],
            w1_confirmation_ref=chain + ':' + digest(raw), w1_inventory_identity=inventory.identity))
        save(self.service, chain, selected)
        return selected, n

    def github_candidates(self, chain, inventory):
        from github_loader import SUPPORTED_EXTS, MAX_FILES_LIMIT
        items = [i for i in inventory.items if i.path and i.path.endswith(SUPPORTED_EXTS)]
        items.sort(key=lambda i: 'test' in i.path.lower() or 'mock' in i.path.lower() or 'migration' in i.path.lower())
        candidates = tuple(items[:MAX_FILES_LIMIT])
        self.persist(chain, 'enumeration-reduction', full_inventory=inventory.identity,
            displayed_entries=[i.entry_id for i in candidates],
            excluded_entries=[i.entry_id for i in inventory.items if i not in candidates],
            reason='existing GitHub source extensions, ordering and file cap; no source-text trimming')
        return candidates

    def github(self, chain, url, token=None):
        self.source_identity(chain, url, '--github / GitHub menu')
        if classify(url) != 'GitHub link':
            raise ValueError('GitHub source is not a recognized GitHub link; no generic/address evidence reuse')
        if self.github_provider:
            observed, contents = self.github_provider(self.service, url, token)
        else:
            from w1_ui import github_intake
            intake, _ = github_intake(self.service, url, token, 'K06', {})
            observed, contents = intake.observed, dict(intake.contents)
        if not isinstance(observed, GitHubSelection):
            raise TypeError('Phase 4 GitHubSelection observation required')
        save(self.service, chain, observed)
        return observed, contents

    def source_identity(self, chain, value, channel):
        kind = classify(value)
        self.persist(chain, 'source-classification', source=value, classification=kind,
                     source_channel=channel)
        if kind == 'Explorer address':
            # These CLI rows do not admit Explorer source retrieval. Preserve
            # the recognized address with explicit unknown identity components,
            # rather than borrowing an HTTP/Telegram package's proof.
            from .adapters.explorer import ExplorerPackage, ProxyBoundary
            why = 'No Explorer source retrieval declared for this CLI chain'
            inv = CollectionInventory('K08', (), 'Explorer', None, 'unknown', why)
            selection = selection_for(inv, {})
            observed = ExplorerPackage(None, value, None, None, None, None, selection,
                (), 'unknown', why, ProxyBoundary(None, None, None, (why,)), (why,))
            ref = save(self.service, chain, observed)
            self.persist(chain, 'source-identity', adapter='ExplorerPackage', ref=ref,
                         source_channel=channel, profile=None, blocker=why)

    def local(self, chain, path):
        self.source_identity(chain, path, 'local file')
        original = Path(path).read_bytes()
        self.service.put(chain, original, 'intake')
        if path.lower().endswith('.zip'):
            from w1_ui import archive_intake
            intake = archive_intake(self.service, original, {})
            save(self.service, chain, intake.observed)
            raise ValueError('ZIP inventory retained; no CLI ZIP audit row declared')
        unit = source_bytes(chain + ':file', path, 0, original)
        inv = CollectionInventory('K13', (CollectionItem('file:0', path, unit.unit_id,
            unit.original_digest),), 'local file', digest((str(Path(path).absolute()), original)),
            'complete', None)
        selected, _ = self.inventory(chain, inv, {'file:0': original}, choice=1)
        if selected.complete_blockers:
            raise ValueError('; '.join(selected.complete_blockers))
        return original

    def context(self, profile, path):
        if self.service.lbs_mode:
            raise ValueError("LBS mode supports only gated two-stage Standard")
        if profile in self.factories:
            ctx = self.factories[profile](self.service, path)
        elif profile == 'Multi' or profile == 'Parallel':
            from .duties import ParticipantExecutionContext
            ctx = ParticipantExecutionContext(self.service, support_variant=self.support_variant)
        elif profile == 'Hierarchical':
            from .hierarchical import HierarchicalExecutionContext
            ctx = HierarchicalExecutionContext(self.service, support_variant=self.support_variant)
        else:
            raise ValueError('AutoPoC requires explicitly configured approved variant/context; no environment defaults')
        from .duties import ParticipantExecutionContext
        from .autopoc import AutoPoCExecutionContext
        from .hierarchical import HierarchicalExecutionContext
        expected = AutoPoCExecutionContext if profile == 'AutoPoC' else (
            HierarchicalExecutionContext if profile == 'Hierarchical' else ParticipantExecutionContext)
        if type(ctx) is not expected or ctx.service is not self.service or ctx.declaration is not None:
            raise ValueError('fresh profile-specific context on this evidence service required')
        return ctx

    def standard_consent(self, result):
        # Every changed disclosure needs a fresh interaction; no default approval.
        seen = set()
        while result.get('disclosure_id') and result['disclosure_id'] not in seen:
            run, identity = result['run_id'], result['disclosure_id']
            seen.add(identity)
            disclosure = self.service.disclosure(run)
            self.write(disclosure.prompt)
            for dimension, needed in (('source', disclosure.source_limited), ('profile', disclosure.profile_limited)):
                if not needed:
                    continue
                self.write(json.dumps(disclosure.actions(dimension)))
                raw = self.read(f'{dimension}: type exact action and then |{identity} (empty holds): ')
                action, separator, supplied = raw.rpartition('|')
                if not separator or supplied != identity or action not in disclosure.actions(dimension):
                    return result
                result = self.service.consent(run, dict(disclosure_id=identity, dimension=dimension,
                    action=action, confirmation_ref='terminal:' + digest(raw)))
                if action in (CANCEL, REVISE):
                    return result
        return result

    def participant_consent(self, ctx):
        disclosure = ctx.disclosure
        if disclosure is None:
            return ctx.release()
        self.write(disclosure.prompt)
        grants = []
        for dimension, needed in (('source', disclosure.source_limited), ('profile', disclosure.profile_limited)):
            if not needed:
                continue
            self.write(json.dumps(disclosure.actions(dimension)))
            raw = self.read(f'{dimension}: exact action|{disclosure.identity} (empty holds): ')
            action, separator, identity = raw.rpartition('|')
            if not separator or identity != disclosure.identity or action not in disclosure.actions(dimension):
                return ctx.release()
            grant = confirm(disclosure, disclosure_id=identity, dimension=dimension, action=action,
                actor=self.service.actor, confirmation_ref='terminal:' + digest(raw),
                sequence=len(self.service.store.events(identity=self.service.actor)) + 1)
            ctx.save(grant)
            grants.append(grant)
            if action in (CANCEL, REVISE):
                return ctx.release(authorizations=tuple(grants))
        return ctx.release(authorizations=tuple(grants))

    def execute(self, chain, row, mode, original, path, **options):
        registry_row = draft_registry().lookup(row)
        move_source = path.lower().endswith('.move')
        self.persist(chain, 'effective-dispatch', row_id=row,
                     effective_dispatch='blocked Move source' if move_source and mode != 'move' else mode,
                     profile=None if move_source else PROFILES[mode],
                     registry_disposition=registry_row.variants[0].disposition,
                     source_digest=digest(original) if original is not None else None,
                     source_path=path, options=options)
        if move_source or mode in ('move', 'critique'):
            if original is not None:
                self.service.put(chain, original, 'blocked-intake')
            return self.blocked(chain, row, 'Unmapped — separate Move support/table approval required' if move_source or mode == 'move'
                else 'Unmapped — source audit plus critique candidate; no AutoPoC verification inference')
        try:
            unit = source_bytes(chain + ':source', path, 0, original)
            save(self.service, chain, unit)
            self.persist(chain, 'source-separation', row_id=row, code=unit.decoded.text,
                         reduction='none; profile preparation is independently observed downstream')
            if mode == 'audit':
                result = self.service.submit(original, path, support_variant=self.support_variant, parent=chain)
                result = self.standard_consent(result)
            else:
                ctx = self.context(PROFILES[mode], path)
                # Fix the parent binding before execution; attach it to the
                # finalized child and check both closures before terminal release.
                parent_ref = ctx.service.put(chain, json.dumps(dict(child_context=type(ctx).__name__, row_id=row)))
                from orchestrator import dispatch_analysis, run_parallel_analysis
                if mode == 'parallel':
                    report, _ = run_parallel_analysis(unit.decoded.text,
                        n_workers=options.get('n_workers', 3), execution_context=ctx)
                else:
                    report = dispatch_analysis(unit.decoded.text, mode, execution_context=ctx,
                        **{k: v for k, v in options.items() if k in ('team', 'focus', 'repo_url', 'protocol_name')})
                if ctx.outcome is None:
                    raise ValueError('profile did not finalize its own evidence')
                ctx.save(dict(cli_chain=chain, row_id=row, parent_ref=parent_ref))
                report = self.participant_consent(ctx)
                result = dict(disposition=ctx.delivery.disposition, run_id=ctx.run,
                    envelope=public(ctx.delivery.envelope), blockers=ctx.delivery.blockers,
                    disclosure=public(ctx.disclosure), disclosure_id=ctx.disclosure.identity if ctx.disclosure else None)
                self.service.put(chain, report, 'profile-qualified-result')
            if result.get('run_id'):
                self.persist(chain, 'child-link', row_id=row, child_run_id=result['run_id'])
            return self.finish(chain, row, result)
        except Exception as exc:
            return self.blocked(chain, row, 'CLI execution/preservation failed: ' + str(exc))

    def interactive(self, choice):
        menu = {'1': ('I01', 'audit'), '2': ('I02', 'audit'), '3': ('I05', 'audit'),
                '4': ('I06', 'multi'), '5': ('I09', 'hierarchical'), '13': ('I12', 'critique'),
                '15': ('I13', 'parallel'), '16': ('I14', 'move'), '21': ('I16', 'audit')}
        if choice not in menu:
            if self.service.lbs_mode:
                self.write('LBS mode refuses excluded legacy menu dispatch')
                return True
            return False
        row, mode = menu[choice]
        chain = self.begin(choice, mode, menu_choice=choice)
        try:
            if choice == '1':
                from main import DEMO_CODE
                self.execute(chain, row, mode, DEMO_CODE.encode(), 'demo.sol')
            elif choice in ('2', '4', '5'):
                url = self.read('GitHub URL: ')
                observed, contents = self.github(chain, url)
                candidates = self.github_candidates(chain, observed.inventory.inventory)
                selected, n = self.inventory(chain, observed.inventory.inventory, contents, candidates=candidates)
                row = 'I%02d' % (int(row[1:]) + (2 if n == 0 else 0 if len(candidates) == 1 else 1))
                bound = GitHubSelection(observed.inventory, selected,
                    observed.invalidation_reason, observed.observed_revision)
                save(self.service, chain, bound)
                if bound.complete_blockers:
                    return bool(self.blocked(chain, row, '; '.join(bound.complete_blockers)))
                options = {}
                if n != 0 and mode == 'multi':
                    team = self.read('Model names (comma-separated; empty uses legacy roster): ')
                    options['team'] = [t.strip() for t in team.split(',')] if team else None
                if n != 0 and mode == 'hierarchical':
                    options['focus'] = self.read('Specific contract (empty for all): ')
                    options['repo_url'] = url
                for item in selected.inventory.items:
                    if item.entry_id in {s.entry_id for s in selected.selected}:
                        self.execute(chain, row, 'audit' if n == 0 else mode,
                                     contents[item.entry_id], item.path, **options)
                if n == 0:
                    self.persist(chain, 'early-return', row_id=row, sentinel='__ALL_DONE__',
                                 complete_requested_profile_inference=False)
            else:
                path = self.read('File or directory path: ')
                if mode == 'move':
                    row = 'I15' if Path(path).is_dir() else 'I14'
                    self.execute(chain, row, mode, None, path)
                else:
                    original = self.local(chain, path)
                    options = {}
                    if mode == 'parallel':
                        workers = self.read('Number of workers (empty uses legacy 3): ')
                        try:
                            options['n_workers'] = int(workers)
                        except ValueError:
                            options['n_workers'] = 3
                    result = self.execute(chain, row, mode, original, path, **options)
                    if choice == '21':
                        self.persist(chain, 'delivery-withheld', row_id=row,
                            reason='External sharing/delivery permissions undeclared; no webhook sent',
                            audit_run_id=result.get('run_id'))
        except Exception as exc:
            self.blocked(chain, row, 'CLI intake/selection failed: ' + str(exc))
        return True

    def flags(self, args, *, argv):
        values = vars(args)
        mode = ('autopoc' if values.get('autopoc') else 'critique' if values.get('critique') else
                next((m for m in ('opcodes', 'combined', 'storage', 'inheritance', 'unified',
                                 'hierarchical', 'multi') if values.get(m)), 'audit'))
        source = 'demo' if values.get('demo') else 'file' if values.get('file') else 'github' if values.get('github') else None
        offset = {'audit': 1, 'autopoc': 2, 'critique': 3, 'hierarchical': 4, 'multi': 5}.get(mode)
        no_index = source == 'github' and values.get('contract_index') is None
        row = 'FQ16' if no_index else ('FQ%02d' % ({'demo': 0, 'file': 5, 'github': 10}[source] + offset)
                                            if source and offset else None)
        chain = self.begin(argv, mode, arguments=values)
        try:
            # Preserve the actual early-handler and source/flag priority. Excluded
            # helpers keep their legacy execution, with no W1 capability claim.
            early = next((k for k in ('cache_stats', 'kb_stats', 'init_config', 'bytecode', 'agentic') if values.get(k)), None)
            if early or not row:
                if self.service.lbs_mode:
                    return self.blocked(chain, row, 'LBS mode refuses excluded legacy dispatch')
                self.persist(chain, 'excluded-dispatch', row_id=None, effective_dispatch=early or mode,
                             reason='No declared I/FQ audit capability')
                from main import cli_mode
                return cli_mode(args)
            self.persist(chain, 'ignored-capability-flags', row_id=row,
                flags={k: values.get(k, False) for k in ('parallel', 'grant_audit', 'json')},
                reason='Legacy flags do not alter effective analysis')
            if source == 'github':
                if not no_index and args.contract_index <= 0:
                    raise ValueError('contract index must be 1-based; zero is not an indexed flag selection')
                observed, contents = self.github(chain, args.github, values.get('token'))
                candidates = self.github_candidates(chain, observed.inventory.inventory)
                selected, n = self.inventory(chain, observed.inventory.inventory, contents, candidates=candidates,
                    choice=0 if no_index else args.contract_index)
                bound = GitHubSelection(observed.inventory, selected,
                    observed.invalidation_reason, observed.observed_revision)
                save(self.service, chain, bound)
                if bound.complete_blockers:
                    return self.blocked(chain, row, '; '.join(bound.complete_blockers))
                for item in selected.inventory.items:
                    if item.entry_id in {s.entry_id for s in selected.selected}:
                        self.execute(chain, row, 'audit' if no_index else mode, contents[item.entry_id], item.path,
                            team=values.get('team'), focus=values.get('focus') or '', repo_url=args.github,
                            protocol_name=values.get('name') or item.path.replace('_', ' ').title())
                if no_index:
                    self.persist(chain, 'early-return', row_id=row, ignored_profile=mode,
                                 effective_dispatch='per-file Standard')
                return
            if source == 'demo':
                from main import DEMO_CODE
                original, path = DEMO_CODE.encode(), 'demo.sol'
            else:
                path = args.file
                original = self.local(chain, path)
            self.execute(chain, row, mode, original, path, team=values.get('team'),
                focus=values.get('focus') or '', protocol_name=values.get('name') or Path(path).stem.title())
        except Exception as exc:
            return self.blocked(chain, row, 'CLI intake/selection failed: ' + str(exc))
