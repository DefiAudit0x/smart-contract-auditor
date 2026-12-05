"""Offline mapped HTTP integration with genuine Flask test clients.

Web startup integrations are outside this increment: compile the actual /batch
handler and decorators into an isolated Flask app, retaining the route body
verbatim. API startup dependencies and transports use the Phase 3B2 harness.
"""
import ast
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import Mock, patch
import zipfile

from tests.test_w1_api_integration import Harness, ROOT, VARIANT, flask, load_module
from w1.adapters import batch_service as orchestration
from w1.adapters.batch_service import archive, folder
from w1.snapshot import digest
from w1.store import Purpose


class CollectionIntegrationTests(Harness):
    def options(self, *paths):
        return dict(w1_enabled='true', w1_selection=list(paths),
                    w1_confirmation_ref='fixture-explicit-confirmation', w1_support_variant=VARIANT)

    def tree(self):
        root = self.root / 'input'
        root.mkdir(exist_ok=True)
        (root / 'A.sol').write_bytes(b'contract A {}\r\n')
        (root / 'B.sol').write_bytes(b'contract B {}\n')
        return root

    def assert_children(self, result, count):
        self.assertEqual(len(result['parent']['children']), count, result)
        self.assertFalse(result['parent']['relationship_analysis'])
        self.assertEqual(result['parent']['cross_file_findings'], [])
        self.assertEqual(len({c['run_id'] for c in result['parent']['children']}), count)
        self.assertEqual(len({c['snapshot_digest'] for c in result['parent']['children']}), count)
        for child in result['results']:
            if child['entry_id'] in {c['entry_id'] for c in result['parent']['children']}:
                self.assertEqual(child['disposition'], 'RELEASED', child)
                self.assertEqual(child['gates'][-1]['state'], 'passed')
                self.assertTrue(self.service.check(self.service.refs(child['run_id'])).valid)

    def zip_bytes(self, entries):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as zf:
            for name, content in entries:
                zf.writestr(name, content)
        return stream.getvalue()

    def test_folder_inventory_and_independent_children(self):
        result = folder(self.service, str(self.tree()), 'K15', self.options('A.sol', 'B.sol'))
        self.assertEqual(len(result['inventory']['items']), 2)
        self.assert_children(result, 2)

    def test_parent_and_originals_preserved_before_model_and_independent_g2(self):
        from w1.api import ExecutionContext
        original_call = ExecutionContext._call
        def call(context, index, prompt):
            # Inspect persistence on the coordinator thread: the transport's
            # worker must not try to acquire the coordinator's store lock.
            events = self.store.events(identity=self.service.actor)
            artifacts = [self.store.read_artifact(e.data['artifact_id'], identity=self.service.actor,
                         purpose=Purpose.REVIEW).content for e in events if e.kind == 'artifact-stored']
            self.assertTrue(any('BatchParent' in a for a in artifacts if isinstance(a, str)))
            self.assertIn(b'contract A {}\r\n', artifacts)
            self.assertIn(b'contract B {}\n', artifacts)
            if 'contract B' in prompt:
                raise OSError('fixture isolated child failure')
            return original_call(context, index, prompt)
        with patch.object(ExecutionContext, '_call', new=call):
            result = folder(self.service, str(self.tree()), 'K15', self.options('A.sol', 'B.sol'))
        self.assertEqual(len(result['parent']['children']), 2)
        by_file = {r['file']: r for r in result['results']}
        self.assertEqual(by_file['A.sol']['disposition'], 'RELEASED')
        self.assertEqual(by_file['B.sol']['disposition'], 'WITHHELD')
        self.assertIsNone(by_file['B.sol']['envelope'])

    def test_explicit_exclusion_and_shortfall_have_no_findings(self):
        root = self.tree()
        (root / 'missing.sol').symlink_to(root / 'absent.sol')
        options = self.options('A.sol', 'missing.sol')
        options['w1_exclusions'] = {'B.sol': 'caller excluded before declaration'}
        result = folder(self.service, str(root), 'K10', options)
        self.assert_children(result, 1)
        self.assertEqual(len(result['results']), 3)
        by_file = {r['file']: r for r in result['results']}
        self.assertEqual(by_file['B.sol']['disposition'], 'EXCLUDED')
        self.assertIn('caller excluded before declaration', by_file['B.sol']['reasons'])
        self.assertEqual(by_file['missing.sol']['disposition'], 'WITHHELD')
        for name in ('B.sol', 'missing.sol'):
            self.assertIsNone(by_file[name]['envelope'])
            self.assertTrue(by_file[name]['reasons'])
        self.assertEqual(self.post.call_count, 2)

    def test_zip_duplicate_unsupported_and_unsafe_entries_isolated(self):
        info = zipfile.ZipInfo('symlink.sol')
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            original = self.zip_bytes([('A.sol', b'contract A {}'), ('D.sol', b'contract D {}'),
                ('D.sol', b'contract Other {}'), ('../escape.sol', b'contract Escape {}'), (info, b'target')])
        result = archive(self.service, original, self.options('A.sol', 'D.sol', '../escape.sol', 'symlink.sol'))
        self.assertEqual(len(result['results']), 5)
        self.assert_children(result, 1)
        for r in result['results']:
            if r['file'] != 'A.sol':
                self.assertEqual(r['disposition'], 'WITHHELD')
                self.assertTrue(r['reasons'])
                self.assertIsNone(r['envelope'])
        self.assertTrue(self.store.read_artifact(digest(original), identity=self.service.actor, purpose=Purpose.REVIEW).valid)

    def test_unconfirmed_selection_runs_no_models(self):
        options = self.options('A.sol')
        del options['w1_confirmation_ref']
        result = folder(self.service, str(self.tree()), 'K15', options)
        self.assertEqual(result['parent']['children'], [])
        self.assertEqual(result['results'][0]['disposition'], 'WITHHELD')
        self.post.assert_not_called()

    def test_parent_preservation_failure_withholds_all(self):
        with patch.object(self.service, 'put', side_effect=OSError('fixture disk failure')):
            result = folder(self.service, str(self.tree()), 'K15', self.options('A.sol', 'B.sol'))
        self.assertIsNone(result['parent'])
        self.assertTrue(all(r['disposition'] == 'WITHHELD' for r in result['results']))
        self.post.assert_not_called()

    def test_child_preservation_failure_is_independent(self):
        put = self.service.put
        failed = [False]
        def fail(run, value, attempt='orchestration'):
            if attempt == 'intake' and value == b'contract B {}\n' and not failed[0]:
                # Parent originals are captured first: fail only child capture.
                matching = [e for e in self.service.events(run) if e.kind == 'artifact-stored']
                if not matching:
                    failed[0] = True
                    raise OSError('fixture child capture failure')
            return put(run, value, attempt)
        with patch.object(self.service, 'put', side_effect=fail):
            result = folder(self.service, str(self.tree()), 'K15', self.options('A.sol', 'B.sol'))
        self.assertTrue(failed[0])
        self.assert_children(result, 1)
        b = next(r for r in result['results'] if r['file'] == 'B.sol')
        self.assertEqual(b['disposition'], 'WITHHELD')
        self.assertIsNone(b['envelope'])

    def test_child_delivery_failure_blocks_affected_file(self):
        put = self.service.put
        def fail(run, value, attempt='orchestration'):
            from w1.delivery import Delivery
            if isinstance(value, Delivery):
                raise OSError('fixture delivery persistence failure')
            return put(run, value, attempt)
        with patch.object(self.service, 'put', side_effect=fail):
            result = folder(self.service, str(self.tree()), 'K15', self.options('A.sol'))
        a = next(r for r in result['results'] if r['file'] == 'A.sol')
        self.assertEqual(a['disposition'], 'WITHHELD')
        self.assertIsNone(a['envelope'])

    def test_context_and_preparation_loss_refused_before_work(self):
        root = self.tree()
        (root / 'A.sol').write_text('import "Missing.sol"; contract A {}')
        (root / 'B.sol').write_text('contract B {}\n' + '// tail\n' * 500)
        result = folder(self.service, str(root), 'K15', self.options('A.sol', 'B.sol'))
        self.assertEqual(result['parent']['children'], [])
        self.assertTrue(all(r['disposition'] == 'WITHHELD' for r in result['results']))
        self.post.assert_not_called()

    def test_existing_zip_safety_rules_retain_inventory_without_execution(self):
        original = self.zip_bytes([('A.sol', b'contract A {}'), ('node_modules/B.sol', b'contract B {}'),
                                   ('run.sh', b'executable')])
        result = archive(self.service, original, self.options('A.sol', 'node_modules/B.sol', 'run.sh'))
        self.assert_children(result, 1)
        self.assertEqual(len(result['results']), 3)
        self.assertTrue(all(r['disposition'] == 'WITHHELD' for r in result['results'] if r['file'] != 'A.sol'))
        self.post.reset_mock()
        with patch('security_utils.MAX_ZIP_MEMBERS', 0):
            rejected = archive(self.service, original, self.options('A.sol'))
        self.assertEqual(len(rejected['inventory']['items']), 3)
        self.assertTrue(all(r['disposition'] == 'WITHHELD' for r in rejected['results']))
        self.post.assert_not_called()

    def test_rejected_zip_is_preserved_and_accounted(self):
        original = b'not a zip'
        result = archive(self.service, original, self.options())
        self.assertTrue(result['selection']['shortfalls'])
        self.post.assert_not_called()
        self.assertTrue(self.store.read_artifact(digest(original), identity=self.service.actor, purpose=Purpose.REVIEW).valid)


@unittest.skipIf(flask is None, 'Flask unavailable; real Flask client tests skipped')
class MappedRouteTests(Harness):
    options = CollectionIntegrationTests.options
    tree = CollectionIntegrationTests.tree
    assert_children = CollectionIntegrationTests.assert_children
    zip_bytes = CollectionIntegrationTests.zip_bytes
    def setUp(self):
        super().setUp()
        exports = {
            'main': {'load_local_contract': Mock()},
            'orchestrator': {'dispatch_analysis': Mock()},
            'chain_loader': {'load_from_explorer': Mock(), 'CHAIN_CONFIG': {'fixture': {}}, 'list_supported_chains': Mock()},
            'diff_audit': {'compute_diff': Mock(), 'run_diff_audit': Mock()},
            'external_analyzers': {'run_external_analyzers': Mock(), 'findings_to_text': Mock()},
            'gas_analysis': {'analyze_gas': Mock(), 'estimate_gas_savings': Mock()},
            'test_generator': {'generate_foundry_test': Mock()},
            'project_detector': {'analyze_project': Mock(return_value={'legacy': 'project'})},
        }
        modules = {}
        for name, values in exports.items():
            module = ModuleType(name)
            module.__dict__.update(values)
            modules[name] = module
        self.batch_module = load_module('_w1_batch_audit', 'batch_audit.py')
        modules['batch_audit'] = self.batch_module
        with patch.dict(sys.modules, modules), patch.object(tempfile, 'gettempdir', return_value=self.directory.name):
            self.api = load_module('_w1_mapped_api', 'api_mode.py')
        self.api.API_KEY = 'fixture-key'
        self.api.ALLOWED_SCAN_ROOTS = (str(self.root),)
        self.api.app.config.update(TESTING=True, W1_SERVICE=self.service)
        self.client = self.api.app.test_client()
        self.headers = {'X-API-Key': 'fixture-key'}
        self.web = flask.Flask('isolated-w1-batch-handler')
        self.web.config.update(TESTING=True, W1_SERVICE=self.service)
        self.render = Mock(side_effect=lambda name, **kwargs: flask.jsonify(template=name, **kwargs))
        namespace = dict(app=self.web, requires_auth=lambda f: f, request=flask.request,
            jsonify=flask.jsonify, os=os, json=json, batch_audit=self.batch_module.batch_audit,
            render_template=self.render, logger=Mock(), extract_zip_safely=lambda zf, root: zf.extractall(root))
        source = ast.parse((ROOT / 'web_ui.py').read_text())
        handler = next(n for n in source.body if isinstance(n, ast.FunctionDef) and n.name == 'batch_page')
        exec(compile(ast.Module(body=[handler], type_ignores=[]), str(ROOT / 'web_ui.py'), 'exec'), namespace)
        self.web_client = self.web.test_client()
        patch.dict(os.environ, BATCH_INPUT_ROOT=str(self.root)).start()

    def api_batch(self, options):
        return self.client.post('/v1/batch', json=dict(path=str(self.tree()), **options), headers=self.headers)

    def explorer_data(self, completeness='complete'):
        return dict(name='Fixture', code='legacy joined source', compiler='fixture-compiler', explorer='fixture-provider',
            package_identity='fixture-package-revision', units=[dict(path='A.sol', original=b'contract A {}')],
            retrieval_completeness=completeness, retrieval_reason=None if completeness == 'complete' else 'unit retrieval shortfall',
            proxy_boundary=dict(proxy_address='fixture-proxy', implementation_address=None,
                                observation_ref='fixture-observed-proxy', not_verified=['implementation source not retrieved']))

    def test_contract_legacy_absent_false_identical(self):
        self.api.load_from_explorer.return_value = self.explorer_data()
        with patch.object(self.api, 'analyze_code', return_value='legacy report'), \
             patch.object(orchestration, 'build_standard', side_effect=AssertionError('no W1')):
            for options in ({}, {'w1_enabled': False}, {'w1_enabled': 'false'}):
                response = self.client.get('/v1/contract/fixture/address', json=options, headers=self.headers)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json(), dict(contract='Fixture', chain='fixture', compiler='fixture-compiler', result='legacy report'))

    def test_api_batch_legacy_absent_false_exact_call(self):
        legacy = dict(total=1, results=[dict(file='A.sol', status='done', result='legacy')])
        with patch.object(self.api, 'batch_audit', return_value=legacy) as batch:
            for options in ({}, {'w1_enabled': False}, {'w1_enabled': 'false'}):
                response = self.api_batch(options)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json(), legacy)
                self.assertEqual(batch.call_args.args, (str(self.root / 'input'), 4))
                self.assertEqual(batch.call_args.kwargs, {})

    def test_web_batch_legacy_folder_and_zip_absent_false(self):
        legacy = dict(total=1, results=[])
        for fields in ({}, {'w1_enabled': 'false'}):
            with patch.object(self.batch_module, 'find_contracts', return_value=[]):
                response = self.web_client.post('/batch', data=dict(path=str(self.tree()), **fields))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json(), dict(template='batch.html', result=dict(total=0, results=[], message='No contracts found')))
            legacy_zip = self.zip_bytes([('A.sol', b'contract A {}')])
            with patch.object(self.batch_module, 'find_contracts', return_value=[]):
                response = self.web_client.post('/batch', data=dict(zipfile=(io.BytesIO(legacy_zip), 'input.zip'), **fields))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json(), dict(template='batch.html', result=dict(total=0, results=[], message='No contracts found')))
            # Invalid legacy ZIP retains the exact template and error.
            response = self.web_client.post('/batch', data=dict(zipfile=(io.BytesIO(b'invalid zip'), 'input.zip'), **fields))
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json(), dict(template='batch.html', result={'error': 'Invalid zip file'}))

    def test_k14_happy_package_proxy_preserved_and_released(self):
        self.api.load_from_explorer.return_value = self.explorer_data()
        result = self.client.get('/v1/contract/fixture/address', json=self.options('A.sol'), headers=self.headers).get_json()
        self.assertEqual(result['results'][0]['disposition'], 'RELEASED', result)
        package = result['package']
        self.assertFalse(package['bytecode_correspondence_verified'])
        self.assertFalse(package['proxy_boundary']['bytecode_correspondence_verified'])
        self.assertEqual(package['proxy_boundary']['observation_ref'], 'fixture-observed-proxy')
        artifacts = [self.store.read_artifact(r, identity=self.service.actor, purpose=Purpose.REVIEW).content
                     for r in self.service.refs(result['parent_id'])]
        self.assertTrue(any('ExplorerPackage' in a for a in artifacts if isinstance(a, str)))
        self.assertIn(b'contract A {}', artifacts)

    def test_k14_incomplete_and_legacy_loader_unknown_withhold(self):
        for data, paths in ((self.explorer_data('partial'), ('A.sol',)),
                            ({'name': 'Old', 'code': 'contract T {}', 'explorer': 'fixture'}, ())):
            self.api.load_from_explorer.return_value = data
            result = self.client.get('/v1/contract/fixture/address', json=self.options(*paths), headers=self.headers).get_json()
            self.assertTrue(result['selection']['shortfalls'])
            self.assertTrue(all(r['disposition'] == 'WITHHELD' for r in result['results']))
            self.assertFalse(result['package']['bytecode_correspondence_verified'])
        self.post.assert_not_called()

    def test_k15_http_happy(self):
        response = self.api_batch(self.options('A.sol', 'B.sol'))
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result['inventory']['row_id'], 'K15')
        self.assert_children(result, 2)

    def test_k10_http_happy(self):
        fields = self.options('A.sol', 'B.sol')
        fields['w1_selection'] = json.dumps(fields['w1_selection'])
        response = self.web_client.post('/batch', data=dict(path=str(self.tree()), **fields))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['inventory']['row_id'], 'K10')
        self.assert_children(response.get_json(), 2)

    def test_k11_http_happy_whole_archive_not_first_directory(self):
        original = self.zip_bytes([('one/A.sol', b'contract A {}'), ('two/B.sol', b'contract B {}')])
        fields = self.options('one/A.sol', 'two/B.sol')
        fields['w1_selection'] = json.dumps(fields['w1_selection'])
        response = self.web_client.post('/batch', data=dict(zipfile=(io.BytesIO(original), 'input.zip'), **fields))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['inventory']['row_id'], 'K11')
        self.assert_children(response.get_json(), 2)

    def test_unconfigured_service_503_without_loader(self):
        self.api.app.config.pop('W1_SERVICE')
        self.web.config.pop('W1_SERVICE')
        responses = [self.client.get('/v1/contract/fixture/address', json=self.options('A.sol'), headers=self.headers),
            self.api_batch(self.options('A.sol')), self.web_client.post('/batch', data={'w1_enabled': 'true'})]
        for response in responses:
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.get_json()['disposition'], 'WITHHELD')
        self.api.load_from_explorer.assert_not_called()

    def test_unmapped_k09_k12_no_standard_construction(self):
        # Compile the unchanged K09 handler into an isolated real Flask app.
        source = ast.parse((ROOT / 'api_routes.py').read_text())
        handler = next(n for n in source.body if isinstance(n, ast.FunctionDef) and n.name == 'api_analyze_project')
        from types import SimpleNamespace
        route_app = flask.Flask('isolated-legacy-k09')
        namespace = dict(api_bp=route_app, rate_limit=lambda n: lambda f: f, require_api_key=lambda f: f,
            request=flask.request, jsonify=flask.jsonify, ensure_report_dir=Mock(), os=os, json=json,
            _reserve_code_audit_usage=lambda: (None, None), _release_code_audit_usage=Mock(),
            validate_zip_infos=lambda zf: [(i, i.filename) for i in zf.infolist()], logger=Mock(),
            Response=flask.Response, stream_with_context=flask.stream_with_context,
            _track_code_audit_stream=lambda stream, reservation: stream, run_pre_scan=lambda code: '')
        exec(compile(ast.Module(body=[handler], type_ignores=[]), str(ROOT / 'api_routes.py'), 'exec'), namespace)
        config = sys.modules['config']
        config.ACTIVE_MODEL = 'fixture'
        config.FREE_MODELS = {'fixture': {'id': 'fixture-model'}}
        stream = ['data: ' + json.dumps({'token': 'Legacy project report with sufficient content.'}) + '\n\n']
        with patch.object(self.transport, '_stream_openrouter', return_value=iter(stream)), \
             patch.object(orchestration, 'build_standard', side_effect=AssertionError('unmapped W1')):
            for fields in ({}, {'w1_enabled': 'false'}):
                response = route_app.test_client().post('/analyze/project', data=dict(
                    project=(io.BytesIO(self.zip_bytes([('T.sol', b'contract T {}')])), 'project.zip'), **fields))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.mimetype, 'text/event-stream')
                # A fresh controlled stream is needed for each legacy request.
                body = response.get_data(as_text=True)
                self.assertIn('Legacy project report with sufficient content.', body)
                self.transport._stream_openrouter.return_value = iter(stream)
                self.api.dispatch_analysis.return_value = 'legacy dispatched report'
                result = self.client.post('/v1/audit', json=dict(code='contract T {}', **fields), headers=self.headers)
                self.assertEqual(result.status_code, 200)
                self.assertEqual(result.get_json(), {'result': 'legacy dispatched report', 'type': 'audit'})
        self.post.assert_not_called()


if __name__ == '__main__':
    unittest.main()
