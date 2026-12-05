"""Phase 4B2: actual handler bodies, real Flask client, offline dependencies."""
import ast
import io
import json
import os
from pathlib import Path
import stat
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import warnings
import zipfile

from tests.test_w1_api_integration import Harness, ROOT, VARIANT, flask
from w1.store import Purpose
from w1.snapshot import digest
import w1_ui


@unittest.skipIf(flask is None, 'Flask unavailable; real Flask client tests skipped')
class UIIntegrationTests(Harness):
    def setUp(self):
        super().setUp()
        self.app = flask.Flask('w1-ui-test', template_folder=str(ROOT / 'templates'), static_folder=str(ROOT / 'static'))
        self.app.secret_key = 'fixture'
        self.app.config.update(TESTING=True, W1_SERVICE=self.service)
        self.app.jinja_env.globals.update(csrf_token=lambda: 'fixture', csp_nonce='fixture')
        self.saved = []
        self.history = []
        self.order = []
        self.dispatch = Mock(return_value='Legacy report with substantive fixture findings.')
        self.legacy_github = Mock(return_value=[dict(name='A.sol', code='contract A {}')])
        self.loader = Mock(return_value=self.explorer_data())
        self.namespace = dict(api_bp=self.app, app=self.app, request=flask.request, jsonify=flask.jsonify,
            Response=flask.Response, stream_with_context=flask.stream_with_context, session=flask.session,
            rate_limit=lambda n: lambda f: f, require_api_key=lambda f: f, requires_auth=lambda f: f,
            requires_admin=lambda f: f, current_user=SimpleNamespace(is_authenticated=False),
            GITHUB_TOKEN=None, is_allowed_analysis_type=lambda t: t == 'audit', json=json, os=os,
            time=SimpleNamespace(time=lambda: 123, strftime=lambda *a: 'fixture-time', localtime=lambda *a: ()),
            logger=Mock(), dispatch_analysis=self.dispatch, ensure_report_dir=Mock(),
            save_report_txt=lambda name, report: self.saved.append((name, report)),
            _save_html_report=lambda name, report, *args: self.saved.append((name, report)),
            _reserve_code_audit_usage=self.reserve, _release_code_audit_usage=Mock(),
            _complete_code_audit_usage=Mock(), run_pre_scan=Mock(return_value=''),
            get_history=lambda **kw: [{k: v for k, v in h.items() if k != 'full_report'} for h in self.history],
            get_history_item=lambda id, **kw: self.history[id - 1] if id <= len(self.history) else None,
            save_history=self.save_history, render_template=flask.render_template,
            load_from_explorer=self.loader, list_supported_chains=lambda: ['fixture'],
            _safe_report_path=lambda name: str(self.root / name), REPORT_DIR=str(self.root),
            send_from_directory=flask.send_from_directory, _fmt_size=lambda size: str(size))
        from security_utils import validate_zip_infos
        self.namespace['validate_zip_infos'] = validate_zip_infos
        self.compile('api_routes.py', ['_track_code_audit_stream', 'api_analyze_github', 'api_github_stream',
            'api_analyze_project', 'api_history_list', 'api_history_save', 'api_history_detail'])
        self.compile('web_ui.py', ['explorer', 'project_page', 'report_interactive', 'download', 'report_list'])
        self.client = self.app.test_client()
        config = sys.modules['config']
        config.API_PROVIDER = 'openrouter'; config.ACTIVE_MODEL = 'fixture'; config.FREE_MODELS = {'fixture': {'id': 'fixture'}}
        config.OLLAMA_MODEL = 'fixture'
        from types import ModuleType
        github = ModuleType('github_loader')
        github.extract_repo_info = lambda url: ('owner', 'repo')
        github.download_contracts = self.legacy_github
        github.get_all_sol_files = self.legacy_github
        github.SUPPORTED_EXTS = ('.sol', '.vy'); github.MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024; github.MAX_FILES_LIMIT = 20
        shared = ModuleType('_shared')
        shared._handle_zip_upload = Mock(return_value={'legacy': 'project detector result'})
        patch.dict(sys.modules, {'github_loader': github, '_shared': shared}).start()
        self.project_legacy = shared._handle_zip_upload
        self.stream = patch.object(self.transport, '_stream_openrouter', side_effect=lambda *a, **k: iter([
            'data: ' + json.dumps({'token': 'Substantive fixture findings with enough characters.'}) + '\n\n',
            'data: ' + json.dumps({'untrusted_extra': 'not progress'}) + '\n\n'])).start()
        self.get = patch.object(self.transport.requests, 'get', side_effect=self.github_get).start()
        self.revisions = ['a' * 40, 'a' * 40]

    def compile(self, path, names):
        tree = ast.parse((ROOT / path).read_text())
        nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
        self.assertEqual(len(nodes), len(names))
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(ROOT / path), 'exec'), self.namespace)

    def reserve(self):
        self.order.append('quota')
        return None, None

    def save_history(self, code, title, snippet, full, severity, **kw):
        self.history.append(dict(id=len(self.history) + 1, title=title, snippet=snippet, full_report=full,
                                 severity_counts=severity, created_at=123))

    def github_get(self, url, **kwargs):
        response = Mock()
        response.__enter__ = Mock(return_value=response); response.__exit__ = Mock(return_value=False)
        response.raise_for_status.return_value = None
        if '/commits/' in url:
            response.json.return_value = {'sha': self.revisions.pop(0)}
        elif '/git/trees/' in url:
            response.json.return_value = {'tree': [dict(path='A.sol', type='blob')], 'truncated': False}
        elif 'raw.githubusercontent.com' in url:
            response.iter_content.return_value = [b'contract A {}\r\n']
        else:
            response.json.return_value = {'default_branch': 'main'}
        return response

    def options(self, *paths):
        return dict(w1_enabled='true', w1_selection=list(paths), w1_confirmation_ref='typed fixture confirmation',
                    w1_support_variant=VARIANT)

    def form_options(self, *paths):
        options = self.options(*paths); options['w1_selection'] = json.dumps(options['w1_selection'])
        return options

    def zip_bytes(self, entries=None):
        out = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(out, 'w') as zf:
                for path, content in entries or [('A.sol', b'contract A {}')]: zf.writestr(path, content)
        return out.getvalue()

    def project(self, fields=None, original=None):
        return self.client.post('/analyze/project', data=dict(project=(io.BytesIO(original or self.zip_bytes()), 'input.zip'), **(fields or {})))

    def events(self, response):
        return [json.loads(line[6:]) for line in response.get_data(as_text=True).splitlines() if line.startswith('data: ')]

    def explorer_data(self):
        return dict(name='Fixture', address='address', chain='fixture', code='legacy assembled', compiler='fixture', explorer='fixture-provider',
            package_identity='fixture-package', units=[dict(path='A.sol', original=b'contract A {}')],
            retrieval_completeness='complete', proxy_boundary=dict(proxy_address='proxy', implementation_address=None,
                observation_ref='fixture-proxy-observation', not_verified=['implementation not retrieved']))

    def test_legacy_github_absent_false_identical(self):
        for path in ('/analyze_github', '/analyze/github'):
            baseline = None
            for fields in ({}, {'w1_enabled': False}, {'w1_enabled': 'false'}):
                response = self.client.post(path, json=dict(url='https://github.com/owner/repo', **fields))
                value = (response.status_code, response.get_data())
                if baseline is None: baseline = value
                self.assertEqual(value, baseline)
        self.get.assert_not_called()
        self.assertTrue(all(not name.startswith('W1_') for name, text in self.saved))

    def test_legacy_project_absent_false_identical_and_quota_first(self):
        baseline = None
        for fields in ({}, {'w1_enabled': 'false'}):
            response = self.project(fields)
            value = (response.status_code, response.get_data())
            if baseline is None: baseline = value
            self.assertEqual(value, baseline)
        self.assertEqual(self.order, ['quota', 'quota'])

    def test_legacy_web_and_history_absent_false_identical(self):
        for path in ('/project', '/explorer'):
            baseline = self.client.get(path).get_data()
            self.assertEqual(self.client.get(path + '?w1_enabled=false').get_data(), baseline)
        for fields in ({}, {'w1_enabled': 'false'}):
            self.assertEqual(self.client.post('/history', json=dict(report='legacy', title='legacy', **fields)).get_json(), {'success': True})
        self.assertEqual(self.history[0]['full_report'], self.history[1]['full_report'])
        self.assertEqual(self.client.get('/history').get_json()['items'][0].keys(), {'id','title','snippet','severity_counts','created_at'})
        self.assertEqual(self.client.get('/history/1').get_json(), self.history[0])
        self.assertEqual(self.client.get('/history/1?w1_enabled=false').get_json(), self.history[0])

    def test_k06_pinned_inventory_selection_unmapped_preserved(self):
        result = self.client.post('/analyze_github', json=dict(url='https://github.com/owner/repo', **self.options('A.sol'))).get_json()
        self.assertEqual(result['disposition'], 'UNMAPPED', result)
        self.assertIsNone(result['envelope']['profile'])
        self.assertEqual(result['observation']['inventory']['revision']['commit_sha'], 'a' * 40)
        self.assertEqual(len(result['selection']['selected']), 1)
        self.assertIn('W1-RECORD:', result['report'])
        self.assertIn('Unmapped', result['report'])
        self.assertTrue(result['filename'].startswith('W1_UNMAPPED_'))
        artifacts = [self.store.read_artifact(ref, identity=self.service.actor, purpose=Purpose.REVIEW).content for ref in self.service.refs(result['parent_id'])]
        self.assertIn(b'contract A {}\r\n', artifacts)
        self.assertTrue(self.service.check(self.service.refs(result['parent_id'])).valid)

    def test_k06_unpinned_and_revision_change_withhold(self):
        for revisions in (['main', 'main'], ['a' * 40, 'b' * 40]):
            self.revisions = revisions
            result = self.client.post('/analyze_github', json=dict(url='https://github.com/owner/repo', **self.options('A.sol'))).get_json()
            self.assertEqual(result['disposition'], 'WITHHELD', result)
            self.assertNotIn('report', result)
        self.dispatch.assert_not_called()
        self.assertFalse(self.saved)

    def test_k07_stream_progress_only_until_preserved_final(self):
        events = self.events(self.client.post('/analyze/github', json=dict(url='https://github.com/owner/repo', **self.options('A.sol'))))
        self.assertEqual(events[-1]['disposition'], 'UNMAPPED')
        self.assertEqual(events[-1]['type'], 'final')
        self.assertTrue(all(e['type'] == 'progress' for e in events[:-1]))
        self.assertIn('Substantive', events[-1]['report'])

    def test_project_accounting_and_quota_order(self):
        original = self.zip_bytes([('A.sol', b'contract A {}'), ('B.sol', b'contract B {}'), ('README', b'info')])
        capture = w1_ui.archive_intake
        def ordered(*a):
            self.assertEqual(self.order[-1], 'quota'); self.order.append('inventory')
            return capture(*a)
        with patch.object(w1_ui, 'archive_intake', side_effect=ordered):
            events = self.events(self.project(self.form_options('A.sol'), original))
        result = events[-1]
        self.assertEqual(result['disposition'], 'UNMAPPED', result)
        self.assertEqual(result['inventory']['row_id'], 'K09')
        self.assertEqual(len(result['inventory']['items']), 3)
        accounted = {e['entry_id'] for e in result['selection']['selected'] + result['selection']['exclusions']}
        self.assertEqual(accounted, {'zip:0', 'zip:1', 'zip:2'})
        self.assertTrue(all(e['type'] == 'progress' for e in events[:-1]))
        self.assertTrue(self.store.read_artifact(digest(original), identity=self.service.actor, purpose=Purpose.REVIEW).valid)

    def test_project_duplicate_unsupported_traversal_others_unaffected(self):
        original = self.zip_bytes([('A.sol', b'contract A {}'), ('D.sol', b'one'), ('D.sol', b'two'),
                                   ('../escape.sol', b'bad'), ('run.sh', b'bad')])
        result = self.events(self.project(self.form_options('A.sol', 'D.sol', '../escape.sol', 'run.sh'), original))[-1]
        self.assertEqual(result['disposition'], 'UNMAPPED', result)
        self.assertEqual([i['entry_id'] for i in result['selection']['selected']], ['zip:0'])
        self.assertEqual({f['entry_id'] for f in result['selection']['shortfalls']}, {'zip:1','zip:2','zip:3','zip:4'})
        self.assertNotIn('bad', self.stream.call_args.args[1])

    def test_k14_explorer_package_proxy_and_file_disposition_rendered(self):
        response = self.client.post('/explorer', data=dict(address='address', chain='fixture', **self.form_options('A.sol')))
        text = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('fixture-package', text); self.assertIn('fixture-proxy-observation', text)
        self.assertIn('RELEASED', text); self.assertIn('retrieval identity only', text)
        self.assertIn('bytecode_correspondence_verified', text); self.assertIn('false', text)

    def test_k14_legacy_loader_withheld_reason(self):
        self.loader.return_value = {'name': 'Old', 'code': 'contract A {}', 'explorer': 'fixture'}
        text = self.client.post('/explorer', data=dict(address='address', chain='fixture', **self.form_options())).get_data(as_text=True)
        self.assertIn('WITHHELD', text); self.assertIn('original Explorer units unavailable', text)
        self.post.assert_not_called()

    def test_k14_loader_failure_is_withheld(self):
        for observation in (None, OSError('fixture loader failure')):
            self.loader.side_effect = observation if isinstance(observation, Exception) else None
            self.loader.return_value = None
            text = self.client.post('/explorer', data=dict(address='address', chain='fixture', **self.form_options())).get_data(as_text=True)
            self.assertIn('WITHHELD', text)
            self.assertIn('could not establish an original source package', text)
        self.post.assert_not_called()

    def test_history_withheld_limited_metadata_survives_list_and_detail(self):
        for disposition in ('WITHHELD', 'LIMITED ANALYSIS'):
            response = self.client.post('/history', json=dict(report='secret findings', title='Complete',
                w1=dict(disposition=disposition, parent_id='fixture-parent', parent_ref='fixture-ref')))
            self.assertEqual(response.status_code, 200)
        listing = self.client.get('/history').get_json()['items']
        for index, disposition in enumerate(('WITHHELD', 'LIMITED ANALYSIS')):
            self.assertEqual(listing[index]['w1']['disposition'], disposition)
            self.assertIn('fixture-parent', listing[index]['title'])
            self.assertEqual(listing[index]['w1']['parent_id'], 'fixture-parent')
            detail = self.client.get('/history/' + str(index+1)).get_json()
            self.assertEqual(detail['w1']['disposition'], disposition)
            self.assertIn(disposition, detail['full_report'])
        self.assertNotIn('secret findings', self.history[0]['full_report'])

    def test_intake_and_delivery_preservation_failures_no_report(self):
        for attempt in ('intake', 'delivery'):
            original_put = self.service.put
            def fail(run, value, stage='orchestration'):
                if stage == attempt: raise OSError('fixture disk failure')
                return original_put(run, value, stage)
            with patch.object(self.service, 'put', side_effect=fail):
                self.revisions = ['a'*40, 'a'*40]
                result = self.client.post('/analyze_github', json=dict(url='https://github.com/owner/repo', **self.options('A.sol'))).get_json()
                self.assertEqual(result['disposition'], 'WITHHELD'); self.assertNotIn('report', result)
                response = self.project(self.form_options('A.sol'))
                result = response.get_json() if response.is_json else self.events(response)[-1]
                self.assertEqual(result['disposition'], 'WITHHELD'); self.assertNotIn('report', result)
        self.assertFalse(self.saved)

    def test_unconfigured_services_503_without_loaders(self):
        self.app.config.pop('W1_SERVICE')
        for path in ('/analyze_github', '/analyze/github'):
            response = self.client.post(path, json=dict(url='url', **self.options()))
            self.assertEqual(response.status_code, 503); self.assertEqual(response.get_json()['disposition'], 'WITHHELD')
        self.assertEqual(self.project(self.form_options()).status_code, 503)
        self.assertEqual(self.client.post('/explorer', data=self.form_options()).status_code, 503)
        self.assertEqual(self.client.post('/project', data=self.form_options()).status_code, 503)
        self.get.assert_not_called(); self.loader.assert_not_called()

    def test_preview_no_analysis_and_changed_inventory_sticky_blocker(self):
        response = self.project(dict(self.form_options(), w1_preview='true'))
        record = response.get_json()
        self.stream.assert_not_called()
        fields = self.form_options('A.sol'); fields['w1_inventory_identity'] = record['inventory_identity']
        changed = self.zip_bytes([('A.sol', b'contract Changed {}')])
        result = self.project(fields, changed).get_json()
        self.assertEqual(result['disposition'], 'WITHHELD'); self.assertIn('invalidated', str(result['blockers']))
        self.stream.assert_not_called()

    def test_web_project_unmapped_record_and_disclosure(self):
        fields = self.form_options('A.sol'); fields['zipfile'] = (io.BytesIO(self.zip_bytes()), 'input.zip')
        response = self.client.post('/project', data=fields)
        text = response.get_data(as_text=True)
        self.assertIn('UNMAPPED', text); self.assertIn('project detector result', text)
        self.assertIn('selection', text); self.assertIn('shortfalls', text)
        self.project_legacy.assert_called_once()

    def test_legacy_web_post_absent_false_identical(self):
        # Loader byte fields are not rendered by the legacy page.
        for path, payload in (('/explorer', {'address': 'address', 'chain': 'fixture'}),
                              ('/project', {})):
            baseline = self.client.post(path, data=payload).get_data()
            self.assertEqual(self.client.post(path, data=dict(payload, w1_enabled='false')).get_data(), baseline)
        def upload(fields):
            return self.client.post('/project', data=dict(zipfile=(io.BytesIO(self.zip_bytes()), 'input.zip'), **fields)).get_data()
        self.assertEqual(upload({}), upload({'w1_enabled': 'false'}))

    def test_stream_error_after_tokens_releases_no_substantive_report(self):
        self.stream.side_effect = lambda *a: iter([
            'data: ' + json.dumps({'token': 'secret substantive findings'}) + '\n\n',
            'data: ' + json.dumps({'error': 'fixture failure'}) + '\n\n'])
        for request in (lambda: self.project(self.form_options('A.sol')),
                        lambda: self.client.post('/analyze/github', json=dict(url='https://github.com/owner/repo', **self.options('A.sol')))):
            events = self.events(request())
            self.assertEqual(events[-1]['disposition'], 'WITHHELD')
            self.assertNotIn('secret substantive', json.dumps(events))
            self.assertNotIn('report', events[-1])

    def test_web_project_error_preserves_unmapped_record_without_findings(self):
        self.project_legacy.return_value = {'error': 'fixture legacy project signature failure'}
        text = self.client.post('/project', data=dict(zipfile=(io.BytesIO(self.zip_bytes()), 'input.zip'),
            **self.form_options('A.sol'))).get_data(as_text=True)
        self.assertIn('WITHHELD', text); self.assertIn('signature failure', text)
        self.assertIn('archive_digest', text)

    def test_templates_selection_only_opted_in(self):
        for name in ('index.html', 'batch.html'):
            rendered = []
            for query in ('', '?w1_enabled=false', '?w1_enabled=true'):
                with self.app.test_request_context('/app' + query):
                    rendered.append(flask.render_template(name))
            self.assertEqual(rendered[0], rendered[1])
            self.assertNotIn('w1-selection', rendered[0]); self.assertIn('w1-selection', rendered[2])
            self.assertIn('Explicit confirmation reference', rendered[2])
            self.assertIn('>[]</textarea>', rendered[2])

    def test_report_list_download_interactive_keep_disclosure(self):
        record = dict(disposition='WITHHELD', parent_id='fixture-parent', envelope=None, non_claims=['No Complete claim'])
        name = 'W1_WITHHELD_fixture.txt'
        (self.root / name).write_text(w1_ui.report_text('Substantive findings withheld.', record))
        self.assertIn('W1_WITHHELD_fixture.txt', self.client.get('/report/list').get_data(as_text=True))
        with self.client.get('/download/' + name) as response:
            self.assertIn('WITHHELD', response.get_data(as_text=True))
        self.assertIn('WITHHELD', self.client.get('/report/interactive/' + name).get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
