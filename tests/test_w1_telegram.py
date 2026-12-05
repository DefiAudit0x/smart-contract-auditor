"""Offline Phase 7B Telegram chains; real handlers and protected W1 service.

Each T row has its own named test, command, result and child run. Prior-phase
transport/AutoPoC fixtures are controlled observations, never operational proof.
"""
import io
import json
import os
from pathlib import Path
import shutil
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

from tests.test_w1_api_integration import Harness, ROOT, VARIANT, load_module
import tests.test_w1_autopoc as auto_fixture
from w1.adapters.batch_service import selection_for
from w1.adapters.collection import CollectionInventory, CollectionItem
from w1.adapters.github import GitHubInventory, GitHubRevision, GitHubSelection
from w1.consent import CANCEL, RELEASE, REVISE
from w1.delivery import NON_CLAIMS
from w1.snapshot import digest
from w1.store import Purpose

CODE = b'contract T { uint x; function f() external {} }\r\n'
ADDRESS = '0x' + 'a' * 40
URL = 'https://github.com/owner/repo'
CHAT, USER = 101, 202


def configure_bot(test):
    # Reserve the module slot so every fixture import is restored by Harness.
    github = ModuleType('github_loader')
    github.SUPPORTED_EXTS, github.MAX_FILES_LIMIT = ('.sol', '.vy'), 20
    patch.dict(sys.modules, {'telegram_bot': ModuleType('telegram_bot'),
                            'github_loader': github}).start()
    test.telegram = load_module('telegram_bot', 'telegram_bot.py')
    test.addCleanup(test.telegram._BOT.stop)
    test.ctx = test.telegram.TelegramExecutionContext(test.service, support_variant=VARIANT)
    test.bot = test.telegram.TelegramBot('offline-fixture', execution_context=test.ctx)
    test.addCleanup(test.bot.stop)
    test.bot._send = Mock()
    test.bot._answer_callback = Mock()
    test.bot._edit_message = Mock()
    test.bot._send_action = Mock()
    # Run the existing dispatch target synchronously without real worker races.
    test.bot._dispatch = Mock(side_effect=lambda fn, chat, *a, **kw: fn(chat, *a, **kw))
    test.get = patch.object(test.telegram.requests, 'get',
                            side_effect=AssertionError('unmocked Telegram/provider request')).start()


class TelegramAssertions:
    def records(self, kind, row=None):
        return [r for r in self.ctx.records if r['kind'] == kind and
                (row is None or r.get('row_id') == row)]

    def result(self):
        return self.records('result')[-1]['result']

    def message(self, raw):
        self.bot._handle_message(raw, CHAT, 303, USER)

    def callback(self, prefix, token, choice, *, user=USER, chat=CHAT):
        cb = dict(id='fixture-callback-' + str(choice), data=f'{prefix}:{token}:{choice}',
                  message=dict(chat=dict(id=chat), message_id=303), **{'from': dict(id=user)})
        self.bot._handle_callback(cb)
        return cb

    def select(self, choice=1):
        token = next(iter(self.ctx.pending_selection))
        self.callback('w1sel', token, choice)
        return token

    def document(self, filename='T.sol', content=CODE):
        self.get.side_effect = [SimpleNamespace(status_code=200,
            json=lambda: {'result': {'file_path': 'fixture-file'}}),
            SimpleNamespace(status_code=200, content=content, text=content.decode('utf-8', errors='replace'))]
        self.bot._handle_document(dict(file_id='fixture-file', file_name=filename,
            file_size=len(content), file_unique_id='fixture-unique'), CHAT, USER)

    def archive(self, entries=None):
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            for path, content in entries or [('A.sol', CODE), ('B.vy', b'x: uint256\n'), ('README.md', b'context')]:
                archive.writestr(path, content)
        self.document('project.zip', out.getvalue())
        return out.getvalue()

    def assert_row(self, row, profile='Standard', released=True):
        self.assertEqual({r['row_id'] for r in self.records('command')}, {row})
        self.assertEqual({r['row_id'] for r in self.records('requested-dispatch')}, {row})
        self.assertEqual({r['row_id'] for r in self.records('effective-dispatch')}, {row})
        results = self.records('result')
        self.assertTrue(results, self.ctx.records)
        self.assertEqual({r['row_id'] for r in results}, {row})
        self.assertEqual({r['profile'] for r in self.records('effective-dispatch')}, {profile})
        self.assertTrue(all(not r['operational_approval'] and not r['evidence_verified'] for r in results))
        chain = self.records('command')[0]['chain_id']
        self.assertTrue(self.service.check(self.service.refs(chain)).valid)
        if released:
            self.assertEqual(self.result()['disposition'], 'RELEASED', self.result())
            child = self.result()['run_id']
            self.assertNotEqual(chain, child)
            self.assertTrue(self.service.check(self.service.refs(child)).valid)
            self.assertTrue(any(r['child_run_id'] == child for r in self.records('child-link')))
        self.assertIn('W1-TELEGRAM:', ''.join(c.args[1] for c in self.bot._send.call_args_list))

    def assert_held(self):
        self.assertEqual(self.result()['disposition'], 'WITHHELD', self.result())
        self.assertIsNone(self.result()['envelope'])


class TelegramTests(TelegramAssertions, Harness):
    def setUp(self):
        Harness.setUp(self)
        configure_bot(self)
        self.pinned, self.changed, self.count = True, False, 2
        self.github_data = CODE
        self.ctx.github_provider = self.github

    def github(self, service, url, token, row, options):
        from w1_ui import capture
        rev = GitHubRevision('owner', 'repo', 'main', 'a' * 40 if self.pinned else None)
        items = tuple(CollectionItem(f'g:{i}', f'C{i}.sol', f'g:{i}', digest(self.github_data))
                      for i in range(self.count))
        inv = CollectionInventory(row, items, 'GitHub', rev.identity, 'complete', None)
        observed = GitHubSelection(GitHubInventory(rev, inv), selection_for(inv, {}))
        if self.changed:
            observed = observed.observe_revision(GitHubRevision('owner', 'repo', 'main', 'b' * 40))
        return capture(service, observed, inv, {i.entry_id: self.github_data for i in items}, options), None

    def explorer(self, source=CODE.decode(), units=None):
        patch.dict(os.environ, {'ETHERSCAN_API_KEY': 'offline-key'}, clear=True).start()
        self.bot._fetch_chain_code = Mock(return_value=dict(source=source[:5000], original_source=source,
            units=units or (), chain='etherscan', provider='etherscan', address=ADDRESS))
        self.message(ADDRESS)
        token = next(iter(self.ctx.pending_selection))
        self.callback('w1provider', token, 1)

    def test_T01_audit_command_independent_standard_chain(self):
        raw = '/audit \n  ' + CODE.decode() + ' \n'
        self.message(raw)
        self.assert_row('T01')
        command = self.records('command')[0]
        self.assertEqual(command['raw'], raw)
        self.assertEqual(command['parsed']['command_body'], raw[6:])
        self.assertEqual(command['parsed']['parsed_code'], CODE.decode().strip())
        reduction = self.records('source-separation')[0]['reduction']
        self.assertEqual(reduction['leading_trimmed'], 4)
        self.assertEqual(reduction['trailing_trimmed'], 4)

    def test_T02_generic_text_independent_standard_chain(self):
        raw = ' \n' + CODE.decode() + '  '
        self.message(raw)
        self.assert_row('T02')
        source = self.records('source-separation')[0]
        self.assertEqual(source['effective_source'], raw)
        self.assertEqual(source['reduction']['source_trim'], 'none')
        self.assertEqual(self.records('command')[0]['parsed']['classification'], 'generic free text')

    def test_T03_non_zip_document_independent_standard_chain(self):
        original = b'\xef\xbb\xbf' + CODE
        self.document(content=original)
        self.assert_row('T03')
        source = self.records('source-separation')[0]
        self.assertEqual(source['original_digest'], digest(original))
        self.assertEqual(source['decoded_text'], original.decode())
        self.assertEqual(source['effective_source'], original.decode())
        self.assertEqual(source['reduction']['encoding'], 'strict UTF-8')

    def test_T04_zip_independent_entry_map_and_explicit_selection(self):
        self.archive()
        self.assertFalse(self.records('effective-dispatch'))
        self.assertFalse(self.records('result'))
        self.post.assert_not_called()
        self.select(3)  # Deliberate all, not an implicit single/default selection.
        self.assert_row('T04')
        preparation = self.records('collection-preparation')[0]
        self.assertEqual(preparation['adapter'], 'ZipInventory')
        self.assertEqual(len(preparation['entry_map']['entries']), 3)
        self.assertEqual([m['path'] for m in preparation['joined_entry_map']], ['A.sol', 'B.vy'])
        self.assertTrue(self.records('adapter-child-link'))

    def test_T05_github_independent_immutable_revision_and_selection(self):
        self.message(URL)
        self.assertFalse(self.records('result'))
        self.post.assert_not_called()
        self.select(1)
        self.assert_row('T05')
        preparation = self.records('collection-preparation')[0]
        self.assertEqual(preparation['revision']['commit_sha'], 'a' * 40)
        self.assertEqual([m['path'] for m in preparation['joined_entry_map']], ['C0.sol'])
        self.assertTrue(preparation['selection']['confirmation_ref'])
        self.assertTrue(self.records('adapter-child-link'))

    def test_T06_explorer_independent_provider_chain_package_and_unit_selection(self):
        self.explorer()
        self.assertFalse(self.records('result'))
        self.post.assert_not_called()
        self.select()
        self.assert_row('T06')
        preparation = self.records('collection-preparation')[0]
        self.assertEqual(preparation['explorer_chain'], 'etherscan')
        self.assertEqual(preparation['address'], ADDRESS)
        self.assertEqual(preparation['provider'], 'etherscan')
        self.assertTrue(preparation['package_identity'])
        self.assertIn('bytecode correspondence not verified', preparation['not_verified'])
        self.bot._fetch_chain_code.assert_called_once_with(ADDRESS, provider='etherscan', with_identity=True)

    def test_command_separation_handles_leading_space_and_case_exactly(self):
        raw = '\n  /AuDiT\t ' + CODE.decode() + '  '
        self.message(raw)
        self.assert_row('T01')
        command = self.records('command')[0]
        self.assertEqual(command['raw'], raw)
        self.assertEqual(command['parsed']['command_body'], '\t ' + CODE.decode() + '  ')
        self.assertEqual(command['parsed']['parsed_code'], CODE.decode().strip())

    def test_direct_audit_slice_is_explicit(self):
        raw = '/audit ' + CODE.decode() + '// ' + 'x' * 4000
        with patch.object(self.service, 'submit', wraps=self.service.submit) as submit:
            self.message(raw)
        source = self.records('source-separation')[0]
        self.assertEqual(source['effective_source'], raw[6:].strip()[:3000])
        self.assertTrue(source['reduction']['run_audit_slice_applied'])
        self.assertEqual(submit.call_args.args[0], source['effective_source'].encode())

    def test_document_both_slices_and_original_bytes_are_recorded(self):
        original = CODE + b'x' * 6000
        self.document(content=original)
        source = self.records('source-separation')[0]
        self.assertEqual(source['decoded_text'], original.decode())
        self.assertEqual(source['pre_audit_source'], original.decode()[:5000])
        self.assertEqual(source['effective_source'], original.decode()[:3000])
        self.assertTrue(source['reduction']['source_slice_applied'])
        self.assertTrue(source['reduction']['run_audit_slice_applied'])

    def test_generic_github_and_address_never_share_chain_or_child_evidence(self):
        self.message(CODE.decode())
        self.message(URL)
        self.select()
        self.explorer()
        self.select()
        commands = self.records('command')
        self.assertEqual({c['row_id'] for c in commands}, {'T02', 'T05', 'T06'})
        self.assertEqual(len({c['chain_id'] for c in commands}), 3)
        self.assertEqual(len({r['result']['run_id'] for r in self.records('result')}), 3)
        for c in commands:
            self.assertEqual({r.get('row_id') for r in self.records('effective-dispatch')
                              if r['chain_id'] == c['chain_id']}, {c['row_id']})
        self.assertEqual(self.records('source-separation')[0]['row_id'], 'T02')

    def test_github_takes_precedence_over_address_and_generic_text(self):
        self.message('look ' + URL + ' ' + ADDRESS)
        self.assertEqual({r['row_id'] for r in self.records('command')}, {'T05'})
        self.assertFalse(self.records('source-separation'))

    def test_long_address_containing_text_remains_generic(self):
        self.message('// long source with address ' + ADDRESS + ' ' + CODE.decode())
        self.assert_row('T02')

    def test_github_select_all_is_explicit_and_maps_each_entry(self):
        self.message(URL)
        self.select(3)
        self.assert_row('T05')
        self.assertEqual(len(self.records('collection-preparation')[0]['joined_entry_map']), 2)

    def test_zip_final_audit_slice_and_per_entry_map_are_recorded(self):
        self.archive([('A.sol', CODE + b'x' * 2200), ('B.sol', CODE + b'y' * 2200)])
        with patch.object(self.service, 'submit', wraps=self.service.submit) as submit:
            self.select(3)
        reduction = self.records('source-reduction')[0]
        self.assertTrue(reduction['run_audit_slice_applied'])
        self.assertEqual(len(reduction['effective_source']), 3000)
        self.assertEqual(len(reduction['input_entries']), 2)
        self.assertTrue(all(m['file_chars'] == 2000 for m in reduction['input_entries']))
        self.assertEqual(submit.call_args.args[0], reduction['effective_source'].encode())

    def test_zip_digest_mismatch_is_withheld(self):
        self.archive()
        pending = next(iter(self.ctx.pending_selection.values()))
        pending['contents'][pending['candidates'][0].entry_id] = b'changed source'
        self.select()
        self.assert_held()
        self.assertIn('differ from entry map', str(self.result()))
        self.post.assert_not_called()

    def test_github_digest_mismatch_is_withheld(self):
        self.message(URL)
        pending = next(iter(self.ctx.pending_selection.values()))
        pending['contents'][pending['candidates'][0].entry_id] = b'changed source'
        self.select()
        self.assert_held()
        self.assertIn('differ from immutable inventory', str(self.result()))
        self.post.assert_not_called()

    def test_github_unpinned_revision_is_withheld(self):
        self.pinned = False
        self.message(URL)
        self.select()
        self.assert_held()
        self.assertIn('unpinned', str(self.result()))
        self.post.assert_not_called()

    def test_github_changed_revision_is_withheld(self):
        self.changed = True
        self.message(URL)
        self.select()
        self.assert_held()
        self.assertIn('revision changed', str(self.result()))
        self.post.assert_not_called()

    def test_selection_rejects_wrong_chat_user_stale_inventory_and_replay(self):
        self.archive()
        token = next(iter(self.ctx.pending_selection))
        self.callback('w1sel', token, 1, user=999)
        self.callback('w1sel', token, 1, chat=999)
        pending = self.ctx.pending_selection[token]
        identity = pending['inventory_identity']
        pending['inventory_identity'] = 'stale'
        self.callback('w1sel', token, 1)
        self.assertFalse(self.records('result'))
        pending['inventory_identity'] = identity
        self.callback('w1sel', token, 1)
        self.assert_row('T04')
        count = len(self.records('result'))
        self.callback('w1sel', token, 1)
        self.assertEqual(len(self.records('result')), count)

    def test_selection_rejects_negative_zero_and_out_of_range_indexes(self):
        self.archive()
        token = next(iter(self.ctx.pending_selection))
        for choice in (-1, 0, 99, 'invalid'):
            self.callback('w1sel', token, choice)
        self.assertFalse(self.records('collection-preparation'))
        self.assertFalse(self.records('result'))

    def test_explorer_provider_rejects_zero_negative_wrong_identity_and_replay(self):
        patch.dict(os.environ, {'ETHERSCAN_API_KEY': 'offline-key'}, clear=True).start()
        self.bot._fetch_chain_code = Mock(return_value={'source': CODE.decode()})
        self.message(ADDRESS)
        token = next(iter(self.ctx.pending_selection))
        for choice in (0, -1, 99):
            self.callback('w1provider', token, choice)
        self.callback('w1provider', token, 1, user=999)
        self.callback('w1provider', token, 1, chat=999)
        self.bot._fetch_chain_code.assert_not_called()
        self.callback('w1provider', token, 1)
        self.callback('w1provider', token, 1)
        self.assertEqual(self.bot._fetch_chain_code.call_count, 1)

    def test_explorer_no_provider_is_withheld_without_fallback(self):
        with patch.dict(os.environ, {}, clear=True):
            self.message(ADDRESS)
        self.assert_held()
        self.assertIn('No configured Explorer provider', str(self.result()))
        self.assertFalse(self.ctx.pending_selection)

    def test_explorer_preserves_full_plain_source_before_slices(self):
        original = CODE.decode() + 'x' * 6000
        self.explorer(original)
        pending = next(iter(self.ctx.pending_selection.values()))
        content = next(iter(pending['contents'].values()))
        self.assertEqual(content, original.encode())
        self.select()
        preparation = self.records('collection-preparation')[0]
        self.assertEqual(preparation['joined_entry_map'][0]['decoded_chars'], len(original))
        self.assertEqual(preparation['joined_characters'], 5000)
        self.assertEqual(len(self.records('source-reduction')[0]['effective_source']), 3000)

    def test_explorer_multifile_package_unit_map_and_digest_check(self):
        self.explorer(units=(('A.sol', CODE), ('B.sol', CODE)))
        pending = next(iter(self.ctx.pending_selection.values()))
        pending['contents'][pending['candidates'][0].entry_id] = b'changed'
        self.select(3)
        self.assert_held()
        self.assertIn('differ from package identity', str(self.result()))
        self.post.assert_not_called()

    def test_non_zip_invalid_utf8_preserved_and_withheld(self):
        original = b'\xff\xfeinvalid'
        self.document(content=original)
        self.assert_held()
        self.assertIn('strict UTF-8', str(self.result()))
        self.post.assert_not_called()
        chain = self.records('command')[0]['chain_id']
        contents = [self.store.read_artifact(r, identity=self.service.actor, purpose=Purpose.REVIEW).content
                    for r in self.service.refs(chain)]
        self.assertIn(original, contents)

    def test_zip_invalid_utf8_is_withheld_without_replacement_decoding(self):
        self.archive([('A.sol', b'\xff')])
        self.select()
        self.assert_held()
        self.post.assert_not_called()

    def test_move_document_remains_unmapped_and_never_runs_standard(self):
        self.document('T.move', b'module T {}')
        self.assert_row('T03', profile=None, released=False)
        self.assert_held()
        self.assertIn('Unmapped', str(self.result()))
        self.post.assert_not_called()

    def test_move_zip_remains_unmapped(self):
        self.archive([('T.move', b'module T {}')])
        self.select()
        self.assert_held()
        self.assertIn('Unmapped', str(self.result()))
        self.post.assert_not_called()

    def test_move_explorer_remains_unmapped(self):
        self.explorer(units=(('T.move', b'module T {}'),))
        self.select()
        self.assert_held()
        self.assertIn('Unmapped', str(self.result()))
        self.post.assert_not_called()

    def test_critique_has_no_telegram_profile_or_autopoc_mapping(self):
        # Existing unknown-command/free-text behavior does not grant a Critique profile.
        self.message('/critique ' + CODE.decode())
        self.assert_row('T02')
        self.assertEqual(self.records('effective-dispatch')[0]['effective_dispatch'], 'audit')
        self.assertNotIn('AutoPoC', str(self.records('effective-dispatch')))

    def test_standard_consent_is_chat_user_run_disclosure_bound_and_single_use(self):
        self.ctx.support_variant = None
        self.message('/audit ' + CODE.decode())
        self.assert_held()
        token, pending = next(iter(self.ctx.pending_consent.items()))
        self.callback('w1cons', token, 0, user=999)
        self.callback('w1cons', token, 0, chat=999)
        self.callback('w1cons', token, -1)
        self.callback('w1cons', token, 99)
        self.assertFalse(self.records('consent-callback'))
        disclosure = self.service.disclosure(pending['run'])
        dimension = pending['dimensions'][0]
        action = RELEASE if disclosure.unexpected else 'Proceed with this incomplete profile'
        index = disclosure.actions(dimension).index(action)
        self.callback('w1cons', token, index)
        self.assertEqual(self.result()['disposition'], 'LIMITED ANALYSIS', self.result())
        proof = self.records('consent-callback')[0]
        self.assertEqual((proof['run_id'], proof['disclosure_id'], proof['chat_id'], proof['user_id']),
                         (pending['run'], pending['disclosure_id'], CHAT, USER))
        self.callback('w1cons', token, index)
        self.assertEqual(len(self.records('consent-callback')), 1)

    def test_changed_disclosure_requires_fresh_bound_callbacks(self):
        self.message("import './Context.sol'; " + CODE.decode())
        self.assert_held()
        self.post.assert_not_called()
        token, pending = next(iter(self.ctx.pending_consent.items()))
        old_disclosure, child = pending['disclosure_id'], pending['run']
        self.callback('w1cons', token, 0)
        self.assert_held()
        self.assertNotIn(token, self.ctx.pending_consent)
        new_token, renewed = next(iter(self.ctx.pending_consent.items()))
        self.assertNotEqual(new_token, token)
        self.assertNotEqual(renewed['disclosure_id'], old_disclosure)
        self.assertEqual(renewed['run'], child)
        self.assertEqual(self.post.call_count, 2)
        self.callback('w1cons', token, 0)
        self.assertEqual(len(self.records('consent-callback')), 1)
        self.callback('w1cons', new_token, 0)
        self.assert_held()  # Fresh source and profile dimensions are separate.
        self.assertIn(new_token, self.ctx.pending_consent)
        self.callback('w1cons', new_token, 0)
        self.assertEqual(self.result()['disposition'], 'LIMITED ANALYSIS', self.result())
        self.assertEqual(len(self.records('consent-callback')), 3)

    def test_consent_cancel_stays_withheld(self):
        self.ctx.support_variant = None
        self.message(CODE.decode())
        token, pending = next(iter(self.ctx.pending_consent.items()))
        disclosure = self.service.disclosure(pending['run'])
        self.callback('w1cons', token, disclosure.actions(pending['dimensions'][0]).index(CANCEL))
        self.assert_held()
        self.assertNotIn(token, self.ctx.pending_consent)

    def test_consent_revise_stays_withheld(self):
        self.ctx.support_variant = None
        self.message(CODE.decode())
        token, pending = next(iter(self.ctx.pending_consent.items()))
        disclosure = self.service.disclosure(pending['run'])
        self.callback('w1cons', token, disclosure.actions(pending['dimensions'][0]).index(REVISE))
        self.assert_held()
        self.assertNotIn(token, self.ctx.pending_consent)

    def test_missing_sender_cannot_authorize_consent(self):
        self.ctx.support_variant = None
        self.bot._handle_message(CODE.decode(), CHAT, 303, None)
        token = next(iter(self.ctx.pending_consent))
        self.callback('w1cons', token, 0, user=None)
        self.assertFalse(self.records('consent-callback'))
        self.assert_held()

    def test_limited_excerpt_keeps_all_material_labels_and_full_disclosure_reference(self):
        self.ctx.excerpt_limit = 20
        result = dict(run_id='protected-full-run', disposition='LIMITED ANALYSIS',
            disclosure_id='immutable-disclosure', blockers=['missing context'],
            envelope=dict(report='findings ' * 1000, source_coverage='Partial source coverage',
                profile_completion='Incomplete Profile', exclusions=['excluded region'],
                limitations=['required worker failed'], autopoc_conclusions='Not performed'))
        text = self.ctx._excerpt('chain', 'T02', result)
        metadata, body = text.split('\n\n', 1)
        self.assertEqual(len(body), 20)
        parsed = json.loads(metadata.removeprefix('W1-TELEGRAM: '))
        self.assertEqual(parsed['full_disclosure_ref'], 'protected-full-run')
        self.assertEqual(parsed['disclosure_id'], 'immutable-disclosure')
        self.assertEqual(parsed['non_claims'], list(NON_CLAIMS))
        self.assertFalse(parsed['operational_approval'])
        self.assertFalse(parsed['evidence_verified'])
        for label in ('Partial source coverage', 'Incomplete Profile', 'excluded region', 'required worker failed'):
            self.assertIn(label, metadata)

    def test_actual_send_cap_does_not_truncate_material_metadata(self):
        chain = self.ctx.begin('T02', CODE.decode(), 'fixture', chat_id=CHAT, user_id=USER)
        result = dict(disposition='LIMITED ANALYSIS', envelope=dict(report='fixture report',
            limitations=['material limitation ' * 400], source_coverage='Partial source coverage'))
        expected = self.ctx._excerpt(chain, 'T02', result)
        # Exercise the actual _send boundary, replacing only requests.post.
        self.bot._send = self.telegram.TelegramBot._send.__get__(self.bot)
        with patch.object(self.telegram.requests, 'post') as post:
            self.ctx._send_result(chain, 'T02', result)
        chunks = [c.kwargs['json']['text'] for c in post.call_args_list]
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(len(c) <= 4000 for c in chunks))
        self.assertEqual(''.join(chunks), expected)

    def test_preservation_failure_sends_no_substantive_output(self):
        with patch.object(self.service, 'put', side_effect=OSError('disk unavailable')):
            with self.assertRaises(OSError):
                self.message(CODE.decode())
        self.bot._send.assert_not_called()

    def test_corrupt_child_dependency_prevents_send(self):
        self.message(CODE.decode())
        result = self.result()
        chain = self.records('command')[0]['chain_id']
        self.bot._send.reset_mock()
        from w1.store import DependencyCheck
        original_check = self.service.check
        with patch.object(self.service, 'check', side_effect=lambda refs: DependencyCheck(tuple(refs), ('missing',), ())
                          if set(self.service.refs(result['run_id'])).issubset(refs) else original_check(refs)):
            with self.assertRaises(OSError):
                self.ctx._send_result(chain, 'T02', result)
        self.bot._send.assert_not_called()

    def test_no_context_legacy_audit_and_generic_dispatch_call_shapes(self):
        self.bot._w1_context = None
        self.bot._dispatch.side_effect = None
        self.message('/audit ' + CODE.decode())
        self.bot._dispatch.assert_called_with(self.bot._run_audit, CHAT, CODE.decode().strip())
        self.message(CODE.decode())
        self.bot._dispatch.assert_called_with(self.bot._run_audit, CHAT, CODE.decode())
        self.assertFalse(self.ctx.records)

    def test_no_context_legacy_github_address_poc_dispatch_call_shapes(self):
        self.bot._w1_context = None
        self.bot._dispatch.side_effect = None
        self.message(URL)
        self.bot._dispatch.assert_called_with(self.bot._handle_github, CHAT, 'github.com/owner/repo')
        self.message(ADDRESS)
        self.bot._dispatch.assert_called_with(self.bot._handle_address, CHAT, ADDRESS)
        self.message('/poc ' + CODE.decode())
        self.bot._dispatch.assert_called_with(self.bot._run_poc, CHAT, CODE.decode().strip())
        self.assertFalse(self.ctx.records)

    def test_no_context_legacy_document_dispatch_stays_unchanged(self):
        self.bot._w1_context = None
        self.bot._dispatch.side_effect = None
        self.document(content=CODE + b'x' * 5100)
        self.bot._dispatch.assert_called_once_with(self.bot._run_audit, CHAT,
                                                   (CODE + b'x' * 5100).decode()[:5000])
        self.assertFalse(self.ctx.records)

    def test_existing_rate_limiter_remains_five_requests_per_chat(self):
        self.bot._dispatch.side_effect = None
        for _ in range(6):
            self.message('/audit ' + CODE.decode())
        self.assertEqual(self.bot._dispatch.call_count, 5)
        self.assertIn('Please wait', self.bot._send.call_args.args[1])
        self.assertFalse(self.ctx.records)

    def test_existing_status_stats_diff_and_gas_do_not_create_w1_rows(self):
        self.bot._cmd_status, self.bot._cmd_stats = Mock(), Mock()
        self.bot._cmd_diff, self.bot._run_gas = Mock(), Mock()
        self.message('/status')
        self.message('/stats')
        self.message('/diff a | b')
        self.message('/gas ' + CODE.decode())
        self.bot._cmd_status.assert_called_once_with(CHAT, 303)
        self.bot._cmd_stats.assert_called_once_with(CHAT)
        self.bot._cmd_diff.assert_called_once_with(CHAT, 'a', 'b')
        self.bot._run_gas.assert_called_once_with(CHAT, CODE.decode().strip())
        self.assertFalse(self.ctx.records)

    def test_existing_callbacks_keep_behavior_and_create_no_w1_rows(self):
        for action in ('audit_help', 'gas_help', 'pdf_help', 'back', 'lang', 'poc_help', 'help', 'noop'):
            self.callback(action, '', '')  # Unrecognized colon form keeps default ack.
            self.bot._handle_callback(dict(id='legacy', data=action,
                message=dict(chat=dict(id=CHAT), message_id=303)))
        self.assertTrue(self.bot._edit_message.called)
        self.assertFalse(self.ctx.records)

    def test_pdf_latent_missing_handler_is_preserved_exactly(self):
        self.assertFalse(hasattr(self.bot, '_run_pdf'))
        with self.assertRaises(AttributeError):
            self.message('/pdf ' + CODE.decode())
        self.assertFalse(self.ctx.records)

    def test_context_must_be_explicit_type(self):
        with self.assertRaises(TypeError):
            self.telegram.TelegramBot(execution_context=object())


class TelegramAutoPoCTests(TelegramAssertions, Harness):
    make_context = auto_fixture.AutoPoCTests.make_context
    model = auto_fixture.AutoPoCTests.model
    command = auto_fixture.AutoPoCTests.command

    def setUp(self):
        Harness.setUp(self)
        modules = {name: ModuleType(name) for name in ('proof_generator', 'auto_poc', 'orchestrator')}
        stubs = {
            'audit_service': ('AuditService',), 'multiaudit': ('multi_audit',),
            'hierarchical_audit': ('hierarchical_audit',),
            'static_analysis': ('analyze_opcodes', 'analyze_storage_single', 'analyze_inheritance',
                'generate_combined_report', '_extract_contracts_from_code'),
            'gas_analysis': ('analyze_gas',), 'permission_analysis': ('analyze_permissions',),
            'external_analyzers': ('run_external_analyzers', 'findings_to_text'),
            'diff_audit': ('run_diff_audit', 'compute_diff')}
        for name, attrs in stubs.items():
            modules[name] = ModuleType(name)
            for attr in attrs:
                setattr(modules[name], attr, Mock())
        patch.dict(sys.modules, modules).start()
        sys.modules['config'].FREE_MODELS = {}
        sys.modules['cli_display'].HAS_RICH = False
        for attr in ('self_critique', 'call_model_with_fallback'):
            setattr(sys.modules['agents'], attr, Mock(return_value='legacy'))
        self.proof = load_module('proof_generator', 'proof_generator.py')
        self.auto = load_module('auto_poc', 'auto_poc.py')
        self.orch = load_module('orchestrator', 'orchestrator.py')
        self.rows, self.critique_changes, self.prompts = ['a'], {}, []
        self.omit, self.fail_stage, self.command_failure = False, None, None
        patch.object(self.proof, 'run_w1_command', side_effect=self.command).start()
        configure_bot(self)
        self.contexts = []
        self.ctx.autopoc_factory = self.factory
        self.addCleanup(self.remove_fixture_workspaces)

    def factory(self, service, filename, parent):
        self.assertIs(service, self.service)
        self.assertEqual(filename, 'telegram-poc.sol')
        context = self.make_context()
        self.contexts.append(context)
        return context

    def remove_fixture_workspaces(self):
        # TEST cleanup only; production D6 and store.release are unchanged.
        for context in self.contexts:
            for attempt in context.attempts:
                if attempt.workspace:
                    shutil.rmtree(attempt.workspace, ignore_errors=True)

    def test_T07_poc_independent_approved_autopoc_D1_through_D6(self):
        self.message('/poc \n' + auto_fixture.CODE + ' \n')
        self.assert_row('T07', profile='AutoPoC')
        context = self.contexts[0]
        self.assertTrue(context.verification_complete)
        self.assertEqual(context.contract.numeric_timeout, 'UNDECLARED')
        self.assertEqual(context.contract.approval, auto_fixture.APPROVAL)
        self.assertEqual(context.contract.approved_rev, auto_fixture.APPROVED_REV)
        self.assertEqual(len(context.attempts), 1)
        attempt = context.attempts[0]
        self.assertTrue(attempt.complete)
        self.assertEqual([c.stage for c in attempt.commands], ['compiler', 'build', 'discover', 'test'])
        self.assertTrue(Path(attempt.workspace, 'test/Attack.t.sol').exists())
        self.assertTrue(self.service.check(attempt.artifact_refs).valid)
        self.assertIn('inconclusive', self.result()['envelope']['autopoc_conclusions'])
        self.assertEqual(self.records('command')[0]['parsed']['command_body'], ' \n' + auto_fixture.CODE + ' \n')

    def test_poc_without_factory_is_held_and_invents_no_environment(self):
        self.ctx.autopoc_factory = None
        self.message('/poc ' + auto_fixture.CODE)
        self.assert_held()
        self.assertIn('compiler, timeout and target environment remain undeclared', str(self.result()))
        self.assertFalse(self.contexts)
        self.assertFalse(self.prompts)

    def test_poc_rejects_wrong_context_type(self):
        self.ctx.autopoc_factory = lambda *a: SimpleNamespace()
        self.message('/poc ' + auto_fixture.CODE)
        self.assert_held()
        self.assertFalse(self.prompts)

    def test_poc_rejects_reused_context(self):
        self.message('/poc ' + auto_fixture.CODE)
        previous = self.contexts[0]
        self.ctx.autopoc_factory = lambda *a: previous
        self.message('/poc ' + auto_fixture.CODE)
        self.assert_held()
        self.assertEqual(len(self.contexts), 1)

    def test_poc_uses_fresh_independent_child_per_message(self):
        self.message('/poc ' + auto_fixture.CODE)
        self.message('/poc ' + auto_fixture.CODE)
        self.assertEqual(len(self.contexts), 2)
        self.assertEqual(len({c.run for c in self.contexts}), 2)
        self.assertEqual(len({r['chain_id'] for r in self.records('command')}), 2)
        self.assertTrue(all(c.verification_complete for c in self.contexts))

    def test_poc_failure_keeps_D6_evidence_and_blocks_complete_claim(self):
        self.command_failure = auto_fixture.CommandObservation('build', ('build',), 1,
                                                              b'full failure stdout', b'full failure stderr', False)
        self.message('/poc ' + auto_fixture.CODE)
        context = self.contexts[0]
        self.assertFalse(context.verification_complete)
        self.assert_held()
        self.assertTrue(context.attempts)
        self.assertTrue(self.service.check(context.attempts[0].artifact_refs).valid)
        self.assertTrue(Path(context.attempts[0].workspace).exists())
        self.assertNotEqual(context.outcome.profile_completion.status, 'Complete')

    def test_poc_incomplete_profile_consent_uses_bound_context(self):
        self.omit = True
        self.message('/poc ' + auto_fixture.CODE)
        self.assert_held()
        token, pending = next(iter(self.ctx.pending_consent.items()))
        self.assertIs(pending['context'], self.contexts[0])
        # Both dimensions remain separately explicit when required.
        for _ in range(2):
            if token not in self.ctx.pending_consent:
                break
            pending = self.ctx.pending_consent[token]
            actions = pending['disclosure'].actions(pending['dimensions'][pending['index']])
            self.callback('w1cons', token, actions.index(RELEASE))
        self.assert_held()
        self.assertTrue(self.records('consent-callback'))
        self.assertNotEqual(self.contexts[0].outcome.profile_completion.status, 'Complete')
        self.assertIsNone(pending['disclosure'].subset)
        self.assertIn('unknown subset', str(self.result()['blockers']))

    def test_poc_command_offset_and_4000_character_slice_recorded(self):
        self.ctx.autopoc_factory = None
        raw = '\n /PoC\t' + auto_fixture.CODE + 'x' * 4100 + ' \n'
        self.message(raw)
        self.assert_held()
        self.assertEqual(self.records('command')[0]['raw'], raw)
        self.assertEqual(self.records('command')[0]['parsed']['command_body'], raw[6:])
        reduction = self.records('source-reduction')[0]
        self.assertEqual(len(reduction['effective_source']), 4000)
        self.assertEqual(reduction['source_reduction']['legacy_poc_input_chars'], 4000)


if __name__ == '__main__':
    unittest.main()
