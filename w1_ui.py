"""Opt-in presentation/intake bridge for Unmapped HTTP rows.

No profile execution or final-boundary claim. Existing W1 adapters and service
own immutable accounting and protected storage; this module owns route I/O.
"""
from dataclasses import dataclass
import io
import json
import re
import stat
from types import SimpleNamespace
from urllib.parse import quote
from uuid import uuid4
import zipfile

from w1.api import public
from w1.adapters.archive import ZipEntryState, ZipInventory
from w1.adapters.collection import CollectionInventory, CollectionItem, CollectionShortfall, UNMAPPED
from w1.adapters.github import GitHubRevision, GitHubInventory, GitHubSelection
from w1.adapters.batch_service import enabled, save, selection_for, withheld
from w1.delivery import NON_CLAIMS
from w1.snapshot import digest
from w1.models import Immutable

MARKER = 'W1-RECORD: '


def report_text(report, record):
    """Visible prefix survives existing history, interactive and download renderers."""
    metadata = {k: record.get(k) for k in ('disposition', 'parent_id', 'parent_ref', 'envelope', 'non_claims', 'inventory', 'selection', 'observation')}
    return MARKER + json.dumps(metadata, sort_keys=True) + '\n\n' + report


def history_record(item):
    text = item.get('full_report', item.get('snippet', ''))
    if isinstance(text, str) and text.startswith(MARKER):
        try:
            metadata = json.loads(text.split('\n', 1)[0][len(MARKER):])
            return dict(item, w1=metadata)
        except (ValueError, TypeError):
            pass
    # Lists do not carry full_report; title contains the compact disposition and parent.
    if isinstance(item.get('title'), str) and item['title'].startswith('[W1 '):
        return dict(item, w1={'disposition': item['title'].split(' ', 2)[1].replace('_', ' '),
                              'parent_id': item['title'].split(']', 1)[0].split(' ', 2)[-1]})
    return item


@dataclass(frozen=True)
class Intake(Immutable):
    parent_id: str
    parent_ref: str
    observed: object
    selection: object
    contents: tuple[tuple[str, bytes], ...]
    blockers: tuple[str, ...]

    def view(self):
        return dict(parent_id=self.parent_id, parent_ref=self.parent_ref,
                    inventory=public(self.selection.inventory),
                    inventory_identity=self.selection.inventory.identity, selection=public(self.selection),
                    observation=public(self.observed), disposition='UNMAPPED',
                    envelope=dict(profile=None, profile_state=UNMAPPED, source_coverage='INCONCLUSIVE',
                                  profile_completion='not established', analytical_conclusions='legacy analysis',
                                  exploit_conclusions='not established',
                                  limitations=('Legacy truncation and replacement decoding remain in effect; '
                                               'inventory and selection do not prove stage delivery or Match.')),
                    non_claims=NON_CLAIMS,
                    blockers=list(self.blockers))

    def prepare(self, service, text):
        service.put(self.parent_id, text, 'legacy-prepared-input')
        if not service.check(service.refs(self.parent_id)).valid:
            raise OSError('prepared input preservation failed')

    def finish(self, service, report):
        record = self.view()
        try:
            if self.blockers:
                return dict(record, **withheld('; '.join(self.blockers)))
            service.put(self.parent_id, report, 'legacy-result')
            save(service, self.parent_id, record)
            if not service.check(service.refs(self.parent_id)).valid:
                raise OSError('evidence unavailable')
            record['report'] = report_text(report, record)
            service.put(self.parent_id, record['report'], 'delivery')
            if not service.check(service.refs(self.parent_id)).valid:
                raise OSError('delivery evidence unavailable')
            return record
        except Exception:
            record.pop('report', None)
            return dict(record, **withheld('Unmapped record preservation failed'))


def capture(service, observed, inventory, contents, options, original=None, blockers=()):
    selected = selection_for(inventory, options)
    problems = list(blockers)
    if not selected.confirmation_ref:
        problems.append('selection not explicitly confirmed')
    if not selected.selected:
        problems.append('no analyzable files explicitly selected')
    if options.get('w1_inventory_identity') and options['w1_inventory_identity'] != inventory.identity:
        problems.append('inventory changed; selection invalidated; new confirmation required')
    run = uuid4().hex
    if original is not None:
        service.put(run, original, 'intake')
    save(service, run, observed)
    ref = save(service, run, selected)
    for content in contents.values():
        service.put(run, content, 'intake')
    if not service.check(service.refs(run)).valid:
        raise OSError('intake preservation failed')
    return Intake(run, ref, observed, selected, tuple(contents.items()), tuple(problems))


def archive_intake(service, original, options):
    from security_utils import validate_zip_infos, MAX_ZIP_MEMBERS, MAX_ZIP_UNCOMPRESSED_BYTES
    entries, contents = [], {}
    state, reason = 'opened', None
    try:
        with zipfile.ZipFile(io.BytesIO(original)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_MEMBERS or sum(i.file_size for i in infos) > MAX_ZIP_UNCOMPRESSED_BYTES:
                state, reason = 'rejected container', 'archive exceeds existing ZIP safety constraints'
            for index, info in enumerate(infos):
                entry, content, status, why = 'zip:' + str(index), None, 'extracted', None
                try:
                    validate_zip_infos(SimpleNamespace(infolist=lambda: [info]))
                except ValueError as exc:
                    status, why = 'unsupported entry', str(exc)
                if state != 'opened':
                    status, why = 'rejected container', reason
                elif info.is_dir() or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG):
                    status, why = 'unsupported entry', 'directory or non-regular ZIP entry'
                if status == 'extracted' and not info.filename.lower().endswith(('.sol', '.vy', '.move')):
                    status, why = 'unsupported entry', 'entry is outside the legacy project source types'
                if status == 'extracted':
                    try:
                        content = zf.read(info)
                        contents[entry] = content
                    except Exception:
                        status, why = 'unreadable', 'ZIP entry bytes unavailable'
                entries.append(ZipEntryState(entry, info.filename, entry,
                    digest(content) if content is not None else None, status, why))
    except (zipfile.BadZipFile, OSError):
        state, reason = 'rejected container', 'Invalid ZIP file'
    observed = ZipInventory('K09', digest(original), tuple(entries),
                            'complete' if state == 'opened' else 'partial', reason, state, reason)
    return capture(service, observed, observed.inventory, contents, options, original,
                   blockers=(() if state == 'opened' else (reason,)))


def github_intake(service, url, token, row, options):
    """Pin before enumeration/download; never infer original bytes from decoded code."""
    import requests
    from github_loader import extract_repo_info, SUPPORTED_EXTS, MAX_DOWNLOAD_BYTES, MAX_FILES_LIMIT
    owner, repo = extract_repo_info(url)
    if not owner or not repo:
        raise ValueError('Invalid GitHub URL')
    base = 'https://api.github.com/repos/' + owner + '/' + repo
    headers = {'Accept': 'application/vnd.github+json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    def get(path):
        response = requests.get(base + path, headers=headers, timeout=30)
        response.raise_for_status()
        return response.json()
    ref = options.get('w1_ref') or get('').get('default_branch')
    def revision():
        sha = get('/commits/' + quote(ref or '', safe='')).get('sha')
        # A branch label, short SHA or tree SHA is not a pinned commit observation.
        if not isinstance(sha, str) or not re.fullmatch(r'[0-9a-fA-F]{40}', sha):
            sha = None
        return GitHubRevision(owner, repo, ref, sha)
    pinned = revision()
    items, contents, failures = [], {}, []
    tree = get('/git/trees/' + (pinned.commit_sha or quote(ref or '', safe='')) + '?recursive=1')
    for index, item in enumerate(tree.get('tree', ())):
        if item.get('type') == 'tree':
            continue
        entry, path = 'github:' + str(index), item.get('path')
        content = None
        if pinned.pinned and item.get('type') == 'blob' and path:
            try:
                raw = 'https://raw.githubusercontent.com/' + owner + '/' + repo + '/' + pinned.commit_sha + '/' + quote(path, safe='/')
                with requests.get(raw, headers=headers, timeout=15, stream=True) as response:
                    response.raise_for_status()
                    chunks, total = [], 0
                    for chunk in response.iter_content(chunk_size=65536):
                        total += len(chunk)
                        if total > MAX_DOWNLOAD_BYTES:
                            raise ValueError('existing download safety cap exceeded')
                        chunks.append(chunk)
                    content = b''.join(chunks)
                    contents[entry] = content
            except Exception:
                failures.append(CollectionShortfall(entry, 'unreadable entry', 'GitHub original bytes unavailable'))
        else:
            failures.append(CollectionShortfall(entry, 'unknown', 'unpinned revision or external/submodule entry'))
        items.append(CollectionItem(entry, path, entry, digest(content) if content is not None else None))
    inv = CollectionInventory(row, tuple(items), 'GitHub', pinned.identity,
        'partial' if tree.get('truncated') else 'complete', 'GitHub tree truncated' if tree.get('truncated') else None, tuple(failures))
    observed = GitHubInventory(pinned, inv)
    selection = selection_for(inv, options)
    selected = GitHubSelection(observed, selection).observe_revision(revision())
    blockers = list(selected.complete_blockers)
    intake = capture(service, selected, inv, contents, options, blockers=tuple(blockers))
    # Legacy ordering and preparation remain explicit; no new support qualification.
    eligible = [i for i in inv.items if i.entry_id in {s.entry_id for s in selection.selected}
                and i.path.endswith(SUPPORTED_EXTS)]
    eligible.sort(key=lambda i: 'test' in i.path.lower() or 'mock' in i.path.lower() or 'migration' in i.path.lower())
    contracts = [dict(name=i.path, code=contents[i.entry_id].decode('utf-8', errors='replace')) for i in eligible[:MAX_FILES_LIMIT]]
    return intake, contracts


def opt_in(options):
    return enabled(options.get('w1_enabled', 'false'))


def guarded_stream(events):
    """Unmapped streams expose progress/diagnostics and gated final records only."""
    try:
        for event in events:
            if event.startswith('data: '):
                data = json.loads(event[6:])
                if data.get('type') == 'error':
                    yield 'data: ' + json.dumps(dict(type='withheld', **withheld('Legacy analysis failed; no findings delivered'))) + '\n\n'
                    return
            yield event
    except Exception:
        yield 'data: ' + json.dumps(dict(type='withheld', **withheld('Analysis or evidence preservation failed'))) + '\n\n'
