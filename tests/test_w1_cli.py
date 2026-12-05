"""Offline CLI chains: actual main entry points and protected W1 service.

Fixtures reuse prior-phase transport harnesses; they confer no operational
qualification. Every registry row has a separately named unittest and run.
"""
import io
import json
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

from tests.test_w1_api_integration import Harness, ROOT, load_module, VARIANT
from w1.duties import ParticipantExecutionContext
from w1.autopoc import AutoPoCExecutionContext
from w1.hierarchical import HierarchicalExecutionContext
import tests.test_w1_duties as duties_fixture
import tests.test_w1_autopoc as autopoc_fixture
import tests.test_w1_hierarchical as hierarchy_fixture
from w1.cli import CLIExecutionContext, classify
from w1.adapters.collection import CollectionInventory, CollectionItem
from w1.adapters.batch_service import selection_for
from w1.adapters.github import GitHubInventory, GitHubRevision, GitHubSelection
from w1.snapshot import digest
from w1.registry import draft_registry

CODE = b'contract T { uint x; }\r\n'
URL = 'https://github.com/owner/repo'


def args(**changes):
    # Real parser supplies all attributes; mirror it for direct cli_mode calls.
    flags = ('demo multi hierarchical opcodes combined storage inheritance critique json parallel '
             'cache_stats kb_stats init_config unified resume sarif autopoc grant_audit')
    values = dict.fromkeys(flags.split(), False)
    values.update(dict(file=None, github=None, token=None, contract_index=None, focus=None,
        team=None, name=None, bytecode=None, agentic=None, webhook=None, webhook_type='discord', parallel_workers=3))
    values.update(changes)
    return SimpleNamespace(**values)


def load_main(test):
    # Only unrelated application startup dependencies are replaced.
    sys.modules['config'].PROGRESS_FILE = str(test.root / 'unused-progress')
    display = sys.modules['cli_display']
    display.prompt_input = Mock(return_value='')
    display.confirm_action = Mock(return_value=False)
    sys.modules['hierarchical_audit'].run_hierarchical_audit_interactive = Mock(return_value='legacy hierarchy')
    sys.modules['static_analysis'].generate_combined_report_interactive = Mock(return_value='legacy combined')
    modules = {}
    for name, attrs in {'bytecode_analyzer': ['analyze_bytecode', 'analyze_contract_from_explorer'],
                         'agentic_auditor': ['analyze_project_agentic'],
                         'webhook_notifier': ['send_report', 'findings_from_audit_report']}.items():
        module = ModuleType(name)
        for attr in attrs:
            setattr(module, attr, Mock(return_value=[]))
        modules[name] = module
    github = ModuleType('github_loader')
    github.download_contracts = Mock(return_value=[dict(name='A.sol', code=CODE.decode())])
    github.SUPPORTED_EXTS, github.MAX_FILES_LIMIT = ('.sol', '.vy'), 20
    github.MAX_DOWNLOAD_BYTES = 2000000
    github.extract_repo_info = lambda url: ('owner', 'repo')
    modules['github_loader'] = github
    modules['main'] = ModuleType('main')
    patch.dict(sys.modules, modules).start()
    return load_module('main', 'main.py')


class CLITests(Harness):
    fake_model = duties_fixture.DutiesTests.fake_model

    def setUp(self):
        Harness.setUp(self)
        self.config = sys.modules['config']
        self.config.FREE_MODELS = {
            'openrouter-free': {'id': 'fixture-free', 'context': 100000},
            'qwen3-coder': {'id': 'fixture-qwen', 'context': 100000},
            'nemotron-3-ultra': {'id': 'fixture-nemotron', 'context': 100000}}
        agents = sys.modules['agents']
        agents.call_model = self.transport.call_model
        for name in ('audit', 'self_critique', 'cache_stats', 'run_parallel', 'call_model_with_fallback'):
            setattr(agents, name, Mock(return_value='legacy-' + name))
        self.console = Mock()
        display = ModuleType('cli_display')
        display.console, display.banner, display.HAS_RICH = self.console, Mock(), False
        modules = {'cli_display': display}
        stubs = {
            'hierarchical_audit': ['hierarchical_audit'],
            'static_analysis': ['analyze_opcodes', 'analyze_storage_single', 'analyze_inheritance', 'generate_combined_report', '_extract_contracts_from_code'],
            'gas_analysis': ['analyze_gas'], 'permission_analysis': ['analyze_permissions'],
            'external_analyzers': ['run_external_analyzers', 'findings_to_text'],
            'diff_audit': ['run_diff_audit', 'compute_diff'], 'auto_poc': ['validate_with_poc_silent']}
        for name, attrs in stubs.items():
            module = ModuleType(name)
            for attr in attrs:
                setattr(module, attr, Mock(return_value='legacy-' + attr))
            modules[name] = module
        for name in ('multiaudit', 'orchestrator', 'audit_service'):
            modules[name] = ModuleType(name)
        self.config.REPORT_DIR = str(self.root / 'unused')
        patch.dict(sys.modules, modules).start()
        self.multi = load_module('multiaudit', 'multiaudit.py')
        self.svc = load_module('audit_service', 'audit_service.py')
        self.orch = load_module('orchestrator', 'orchestrator.py')
        self.context = ParticipantExecutionContext(self.service, support_variant=VARIANT)
        self.calls = []
        self.fail_models = set()
        self.fail_discussion = False
        self.long_analyst = False
        self.long_validated = False
        self.branch_analyze = self.multi.analyze_code
        self.model_call = patch.object(self.transport, 'call_model', side_effect=self.fake_model).start()
        self.multi.call_model = self.fake_model
        self.pipeline.call_model = self.fake_model
        self.validation.call_model = self.fake_model
        self.main = load_main(self)
        self.output, self.answers, self.contexts = [], [], []
        self.count = 1
        self.revision_changed = False
        self.pinned = True
        self.ctx = CLIExecutionContext(self.service, read=self.read, write=self.output.append,
            github_provider=self.github, support_variant=VARIANT)
        self.path = self.root / 'T.sol'
        self.path.write_bytes(CODE)

    def read(self, prompt):
        if self.answers:
            answer = self.answers.pop(0)
            if answer == 'CONFIRM':
                inv = self.last_inventory
                return '1 ' + inv.identity
            if answer == 'ALL':
                return '0 ' + self.last_inventory.identity
            if answer == 'FILE':
                # Local inventory is content/path bound, not the GitHub one.
                identity = next(line[len('Inventory '):] for line in reversed(self.output)
                                if line.startswith('Inventory '))
                return '1 ' + identity
            return answer
        return ''

    def github(self, service, url, token):
        rev = GitHubRevision('owner', 'repo', 'main', 'a' * 40 if self.pinned else None)
        items = tuple(CollectionItem('g:' + str(i), f'C{i}.sol', 'g:' + str(i), digest(CODE))
                      for i in range(self.count))
        inv = CollectionInventory('K06', items, 'GitHub', rev.identity, 'complete', None)
        self.last_inventory = inv
        observed = GitHubSelection(GitHubInventory(rev, inv), selection_for(inv, {}))
        if self.revision_changed:
            observed = observed.observe_revision(GitHubRevision('owner', 'repo', 'main', 'b' * 40))
        return observed, {i.entry_id: CODE for i in items}

    def results(self):
        return [r for r in self.ctx.records if r['kind'] == 'result']

    def effective(self):
        return [r for r in self.ctx.records if r['kind'] == 'effective-dispatch']

    def flag(self, options, raw=None):
        with patch.object(sys, 'argv', ['main.py'] + (raw or ['--demo'])):
            return self.main.cli_mode(options, execution_context=self.ctx)

    def assert_row(self, row, mode):
        self.assertTrue(self.results(), self.output)
        self.assertEqual({r['row_id'] for r in self.results()}, {row})
        self.assertEqual({r['row_id'] for r in self.effective()}, {row})
        self.assertEqual({r['effective_dispatch'] for r in self.effective()}, {mode})
        self.assertTrue(all(not r['operational_approval'] and not r['evidence_verified'] for r in self.results()))
        self.assertTrue(self.service.check(self.service.refs(self.ctx.records[0]['chain_id'])).valid)
        if mode == 'audit':
            self.assertTrue(all(r['result'].get('run_id') for r in self.results()), self.results())
            self.assertTrue(all(r['result']['disposition'] == 'RELEASED' for r in self.results()), self.results())
        if mode in ('critique', 'move'):
            self.assertTrue(all(r['result']['envelope'] is None for r in self.results()))
            self.assertIn('Unmapped', str(self.results()))

    def exercise_interactive(self, row):
        number = int(row[1:])
        menu = {1: '1', 2: '2', 3: '2', 4: '2', 5: '3', 6: '4', 7: '4', 8: '4',
                9: '5', 10: '5', 11: '5', 12: '13', 13: '15', 14: '16', 15: '16', 16: '21'}[number]
        mode = 'critique' if number == 12 else 'parallel' if number == 13 else 'move' if number in (14, 15) else (
               'multi' if number in (6, 7) else 'hierarchical' if number in (9, 10) else 'audit')
        if number in (2, 3, 4, 6, 7, 8, 9, 10, 11):
            self.count = 1 if number in (2, 6, 9) else 2
            self.answers = [URL, 'ALL' if number in (4, 8, 11) else 'CONFIRM']
        elif number != 1:
            self.answers = [str(self.root if number == 15 else self.path), 'FILE']
        self.assertTrue(self.ctx.interactive(menu))
        self.assert_row(row, mode)
        if number in (4, 8, 11):
            self.assertEqual(len(self.results()), 2)
            self.assertEqual(len({r['result']['run_id'] for r in self.results()}), 2)
            self.assertTrue(any(r['kind'] == 'early-return' for r in self.ctx.records))
        if number == 16:
            self.assertTrue(any(r['kind'] == 'delivery-withheld' for r in self.ctx.records))
            self.main.send_report.assert_not_called()

    def exercise_flag(self, row):
        number = int(row[2:])
        source = 'demo' if number <= 5 else 'file' if number <= 10 else 'github'
        mode = ('audit', 'autopoc', 'critique', 'hierarchical', 'multi')[(number-1) % 5] if number != 16 else 'audit'
        options = {source: True if source == 'demo' else str(self.path) if source == 'file' else URL}
        if mode != 'audit':
            options[mode] = True
        if source == 'github':
            options['contract_index'] = None if number == 16 else 1
            self.answers = ['ALL' if number == 16 else 'CONFIRM']
        elif source == 'file':
            self.answers = ['FILE']
        self.flag(args(**options))
        self.assert_row(row, mode)
        if mode == 'autopoc':
            self.assertIn('explicitly configured', str(self.results()))

    def test_closed_32_rows_have_independent_named_tests(self):
        rows = {r.key for r in draft_registry().rows if r.key.startswith(('I', 'FQ'))}
        self.assertEqual(rows, {name[5:] for name in dir(type(self)) if name.startswith(('test_I', 'test_FQ'))})

    def test_actual_interactive_entry_uses_context(self):
        self.answers = ['1', '0']
        self.main.interactive_mode(execution_context=self.ctx)
        self.assert_row('I01', 'audit')
        self.main.prompt_input.assert_not_called()

    def test_syntax_and_code_retained_without_strip(self):
        self.path.write_bytes(b'\xef\xbb\xbf  contract T {}\r\n\t')
        self.answers = ['FILE']
        raw = ['--file', str(self.path), '--parallel', '--json', '--grant-audit']
        self.flag(args(file=str(self.path), parallel=True, json=True, grant_audit=True), raw)
        command = next(r for r in self.ctx.records if r['kind'] == 'command')
        self.assertEqual(command['raw'], tuple(raw))
        source = next(r for r in self.ctx.records if r['kind'] == 'source-separation')
        self.assertEqual(source['code'], self.path.read_bytes().decode())
        self.assert_row('FQ06', 'audit')

    def test_classifications_cannot_borrow_github_evidence(self):
        for value, kind in [('contract T {}', 'generic text'), (URL, 'GitHub link'),
                            ('0x' + '1' * 40, 'Explorer address')]:
            self.assertEqual(classify(value), kind)
        for value in ('contract T {}', '0x' + '1' * 40):
            self.flag(args(github=value, contract_index=1), ['--github', value, '--contract-index', '1'])
        self.assertFalse(self.effective())
        self.assertTrue(all(r['result']['envelope'] is None for r in self.results()))
        self.assertEqual(len({r['chain_id'] for r in self.results()}), 2)
        identities = [r for r in self.ctx.records if r['kind'] == 'source-identity']
        self.assertEqual(len(identities), 1)
        self.assertEqual(identities[0]['adapter'], 'ExplorerPackage')
        self.assertIsNone(identities[0]['profile'])

    def test_sole_result_requires_explicit_confirmation(self):
        self.answers = [URL, '']
        self.ctx.interactive('2')
        self.assertFalse(self.effective())
        self.assertIn('nothing selected', str(self.results()))

    def test_stale_inventory_confirmation_is_rejected(self):
        self.answers = [URL, '1 stale-identity']
        self.ctx.interactive('2')
        self.assertFalse(self.effective())

    def test_selected_flag_confirmation_must_match_index(self):
        self.count = 2
        self.answers = ['ALL']
        self.flag(args(github=URL, contract_index=1))
        self.assertFalse(self.effective())
        self.assertIn('differs from requested index', str(self.results()))

    def test_unpinned_or_changed_revision_never_executes(self):
        for pinned, changed in ((False, False), (True, True)):
            self.pinned, self.revision_changed = pinned, changed
            self.answers = ['CONFIRM']
            self.flag(args(github=URL, contract_index=1))
        self.assertFalse(self.effective())
        self.assertTrue(all(r['result']['envelope'] is None for r in self.results()))

    def test_fq16_early_return_overrides_every_requested_profile(self):
        self.count = 2
        for mode in ('autopoc', 'critique', 'hierarchical', 'multi'):
            self.answers = ['ALL']
            self.flag(args(github=URL, **{mode: True}))
        self.assertEqual(len(self.results()), 8)
        self.assertEqual({r['row_id'] for r in self.results()}, {'FQ16'})
        self.assertEqual({r['effective_dispatch'] for r in self.effective()}, {'audit'})
        self.assertEqual(len({r['result']['run_id'] for r in self.results()}), 8)
        requested = {r['requested_dispatch'] for r in self.ctx.records if r['kind'] == 'command'}
        self.assertEqual(requested, {'autopoc', 'critique', 'hierarchical', 'multi'})

    def test_no_invented_flag_capabilities(self):
        for ignored in ('parallel', 'grant_audit', 'json'):
            self.flag(args(demo=True, **{ignored: True}))
        self.assertEqual({r['effective_dispatch'] for r in self.effective()}, {'audit'})
        self.assertEqual({r['row_id'] for r in self.results()}, {'FQ01'})

    def test_multi_has_own_duties_and_child_link(self):
        self.flag(args(demo=True, multi=True, team=['openrouter-free', 'qwen3-coder']))
        self.assert_row('FQ05', 'multi')
        result = self.results()[-1]['result']
        self.assertEqual(result['disposition'], 'RELEASED', result)
        # The child's delivery envelope carries the fixture report text, not a
        # profile name; the effective-dispatch record is where the profile is
        # guaranteed recorded.
        self.assertEqual({r['profile'] for r in self.effective()}, {'Multi'})
        self.assertTrue(any(r['kind'] == 'child-link' for r in self.ctx.records))

    def test_interactive_parallel_uses_fixed_worker_graph(self):
        def parallel(items):
            return [(item['label'], self.fake_model(item['model_id'], item['prompt'],
                    observation=item['observation']), None) for item in items]
        sys.modules['agents'].run_parallel = parallel
        self.answers = [str(self.path), 'FILE', '2']
        self.ctx.interactive('15')
        self.assert_row('I13', 'parallel')
        result = self.results()[-1]['result']
        self.assertEqual(result['disposition'], 'RELEASED', result)
        self.assertIn('Parallel', str(result['envelope']))

    def test_limited_excerpt_keeps_material_labels_outside_truncation(self):
        from w1.cli import qualified_excerpt
        record = dict(row_id='I13', result=dict(disposition='LIMITED ANALYSIS',
            envelope=dict(report='findings ' * 1000, source_coverage='Partial source coverage',
                profile_completion='Incomplete Profile', limitations=['required worker failed'],
                non_claims=['no exploit inference']), disclosure={'omissions': ['region x']}))
        text = qualified_excerpt(record, 'protected:full-disclosure', limit=20)
        metadata, body = text.split('\n\n', 1)
        self.assertEqual(len(body), 20)
        self.assertIn('Partial source coverage', metadata)
        self.assertIn('Incomplete Profile', metadata)
        self.assertIn('required worker failed', metadata)
        self.assertIn('region x', metadata)
        self.assertIn('protected:full-disclosure', metadata)

    def test_main_parser_injects_context_without_new_policy_flags(self):
        with patch.object(sys, 'argv', ['main.py', '--demo', '--parallel', '--json']), \
             patch.object(self.main, 'ensure_report_dir'), patch.object(self.main, 'setup_output'):
            self.main.CLIApp.run(execution_context=self.ctx)
        self.assert_row('FQ01', 'audit')
        command = next(r for r in self.ctx.records if r['kind'] == 'command')
        self.assertEqual(command['raw'], ('--demo', '--parallel', '--json'))

    def test_intake_digest_mismatch_never_executes(self):
        provider = self.ctx.github_provider
        def changed(*a):
            observed, contents = provider(*a)
            contents['g:0'] = b'changed source'
            return observed, contents
        self.ctx.github_provider = changed
        self.answers = ['CONFIRM']
        self.flag(args(github=URL, contract_index=1))
        self.assertFalse(self.effective())
        self.assertIn('differ from enumerated', str(self.results()))

    def test_legacy_interactive_dispatch_unchanged(self):
        handler = Mock()
        self.main.prompt_input.side_effect = ['1', '0']
        with patch.dict(self.main.INTERACTIVE_DISPATCH, {'1': handler}):
            self.main.interactive_mode()
        handler.assert_called_once_with()
        self.assertFalse(self.ctx.records)

    def test_local_invalid_utf8_is_preserved_and_held(self):
        self.path.write_bytes(b'\xff')
        self.flag(args(file=str(self.path)))
        self.assertFalse(self.effective())
        self.assertEqual(self.results()[-1]['result']['disposition'], 'WITHHELD')

    def test_zip_retains_phase4_inventory_without_invented_cli_profile(self):
        source = self.root / 'project.zip'
        with zipfile.ZipFile(source, 'w') as archive:
            archive.writestr('A.sol', CODE)
        self.flag(args(file=str(source)))
        self.assertFalse(self.effective())
        self.assertIn('no CLI ZIP audit row', str(self.results()))

    def test_move_source_cannot_borrow_generic_source_profile(self):
        source = self.root / 'T.move'
        source.write_bytes(b'module T {}')
        self.answers = ['FILE']
        self.flag(args(file=str(source)))
        self.assertEqual(self.results()[-1]['row_id'], 'FQ06')
        self.assertEqual(self.effective()[-1]['effective_dispatch'], 'blocked Move source')
        self.assertIsNone(self.effective()[-1]['profile'])
        self.assertIsNone(self.results()[-1]['result']['envelope'])
        self.assertNotIn('run_id', self.results()[-1]['result'])

    def test_critique_never_calls_legacy_critique_or_autopoc(self):
        with patch.object(self.main.svc, 'run_critique') as critique, patch.object(self.orch, 'validate_with_poc_silent') as verify:
            self.flag(args(demo=True, critique=True))
        critique.assert_not_called(); verify.assert_not_called()
        self.assertIn('no AutoPoC verification inference', str(self.results()))

    def test_limited_disclosure_requires_typed_action_and_retains_labels(self):
        self.flag(args(demo=True))
        # Unknown variant forces incomplete delivery and a full disclosure offer.
        self.ctx.support_variant = None
        self.flag(args(demo=True))
        result = self.results()[-1]['result']
        self.assertEqual(result['disposition'], 'WITHHELD')
        self.assertIn('LIMITED ANALYSIS', '\n'.join(self.output))
        self.assertIn('INCOMPLETE PROFILE', '\n'.join(self.output))
        self.assertIn('full_disclosure_ref', self.output[-1])
        self.assertIsNone(result['envelope'])

    def test_standard_consent_exact_binding_and_release(self):
        self.ctx.support_variant = None
        def approve(prompt):
            # Prompt carries the immutable disclosure id for the current run.
            if 'exact action' in prompt:
                identity = prompt.split('|', 1)[1].split(' ', 1)[0]
                return 'Release these limited findings|' + identity
            return ''
        self.ctx.read = approve
        self.flag(args(demo=True))
        result = self.results()[-1]['result']
        self.assertEqual(result['disposition'], 'LIMITED ANALYSIS', result)
        self.assertIsNotNone(result['envelope'])
        self.assertIn('Incomplete Profile', str(result['envelope']))
        self.assertIn('full_disclosure_ref', self.output[-1])

    def test_legacy_flag_path_unchanged_without_context(self):
        with patch.object(self.main, 'dispatch_analysis', return_value='legacy-report') as dispatch, \
             patch.object(self.main.svc, 'save_report', return_value='legacy-path') as save_report:
            self.main.cli_mode(args(demo=True, parallel=True, grant_audit=True, json=True))
        self.assertEqual(dispatch.call_args.args, (self.main.DEMO_CODE, 'audit'))
        save_report.assert_called_once_with('audit_demo.txt', 'legacy-report')
        self.assertFalse(self.ctx.records)

    def test_legacy_no_index_early_return_unchanged(self):
        with patch.object(self.main.svc, 'run_audit', return_value='legacy') as audit, \
             patch.object(self.main.svc, 'save_report'), patch.object(self.main, 'dispatch_analysis') as dispatch:
            self.main.cli_mode(args(github=URL, autopoc=True, multi=True))
        audit.assert_called_once_with(CODE.decode())
        dispatch.assert_not_called()

    def test_preservation_failure_never_releases_substantive_output(self):
        with patch.object(self.service, 'put', side_effect=OSError('disk unavailable')):
            with self.assertRaises(OSError):
                self.flag(args(demo=True))
        self.assertFalse(self.output)


def interactive_test(row):
    def test(self):
        self.exercise_interactive(row)
    return test


def flag_test(row):
    def test(self):
        self.exercise_flag(row)
    return test


for index in range(1, 17):
    setattr(CLITests, 'test_I%02d' % index, interactive_test('I%02d' % index))
    setattr(CLITests, 'test_FQ%02d' % index, flag_test('FQ%02d' % index))


class AutoPoCCLITests(Harness):
    make_context = autopoc_fixture.AutoPoCTests.make_context
    model = autopoc_fixture.AutoPoCTests.model
    command = autopoc_fixture.AutoPoCTests.command

    def setUp(self):
        Harness.setUp(self)
        modules = {}
        for name in ('proof_generator', 'auto_poc', 'orchestrator'):
            modules[name] = ModuleType(name)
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
        self.rows = ['a']
        self.critique_changes = {}
        self.omit = False
        self.fail_stage = None
        self.prompts = []
        self.context = self.make_context()
        patch.object(self.proof, 'run_w1_command', side_effect=self.command).start()
        self.command_failure = None
        self.contexts, self.output = [], []
        self.ctx = CLIExecutionContext(self.service, read=lambda _: '', write=self.output.append,
            factories={'AutoPoC': self.factory}, support_variant=VARIANT)
        self.source = self.root / 'T.sol'
        self.source.write_text(autopoc_fixture.CODE)

    def factory(self, service, path):
        context = self.make_context()
        self.contexts.append(context)
        return context

    def exercise_autopoc_flag(self, row):
        # Drive each real flag source branch through Phase 6 independently.
        module = ModuleType('main')
        module.DEMO_CODE = autopoc_fixture.CODE
        patch.dict(sys.modules, {'main': module}).start()
        data = autopoc_fixture.CODE.encode()
        self.source.write_bytes(data)
        rev = GitHubRevision('owner', 'repo', 'main', 'a' * 40)
        inv = CollectionInventory('K06', (CollectionItem('g:0', 'src/T.sol', 'g:0', digest(data)),),
                                  'GitHub', rev.identity, 'complete', None)
        observed = GitHubSelection(GitHubInventory(rev, inv), selection_for(inv, {}))
        self.ctx.github_provider = lambda *a: (observed, {'g:0': data})
        def read(prompt):
            if 'INVENTORY_ID' in prompt:
                identity = next(s[len('Inventory '):] for s in reversed(self.output) if s.startswith('Inventory '))
                return '1 ' + identity
            return ''
        self.ctx.read = read
        source = dict(demo=True) if row == 'FQ02' else dict(file=str(self.source)) if row == 'FQ07' else dict(github=URL, contract_index=1)
        self.ctx.flags(args(autopoc=True, **source), argv=('--autopoc', '--' + next(iter(source))))
        self.assertEqual(len(self.contexts), 1)
        context = self.contexts[0]
        self.assertTrue(context.verification_complete)
        self.assertTrue(context.records)
        self.assertTrue(context.attempts)
        results = [r for r in self.ctx.records if r['kind'] == 'result']
        self.assertEqual({r['row_id'] for r in results}, {row})
        self.assertEqual(results[-1]['result']['disposition'], 'RELEASED', results)


class HierarchicalCLITests(Harness):
    model = hierarchy_fixture.HierarchicalTests.model

    def setUp(self):
        Harness.setUp(self)
        config = sys.modules['config']
        config.FREE_MODELS = {'llama-3.3-70b': {'id': 'fixture-primary'}, 'fallback': {'id': 'fixture-fallback'}}
        config.MODEL_FALLBACK_CHAIN = ['llama-3.3-70b', 'fallback']
        config.PARALLEL_MAX_WORKERS = 2
        config.REPORT_DIR = str(self.root / 'reports')
        config.PROGRESS_FILE = str(self.root / 'reports' / 'progress.json')
        agents = sys.modules['agents']
        agents.call_model_with_fallback = Mock(return_value='legacy model report')
        agents.truncate_code = lambda code, model: code
        for attr in ('audit', 'self_critique', 'cache_stats', 'run_parallel'):
            setattr(agents, attr, Mock())
        display = ModuleType('cli_display')
        display.console, display.progress_context, display.HAS_RICH, display.banner = Mock(), Mock(), False, Mock()
        static = ModuleType('static_analysis')
        for attr in ('analyze_opcodes', 'analyze_storage_single', 'analyze_inheritance', 'generate_combined_report', '_extract_contracts_from_code'):
            setattr(static, attr, Mock(return_value='fixture ' + attr))
        external = ModuleType('external_analyzers')
        external.run_external_analyzers = Mock(return_value=[])
        external.findings_to_text = Mock(return_value='fixture external findings')
        external.tool_available = Mock(return_value=False)
        modules = {'cli_display': display, 'static_analysis': static, 'external_analyzers': external}
        for name, attrs in {'gas_analysis': ['analyze_gas'], 'permission_analysis': ['analyze_permissions'],
                            'diff_audit': ['run_diff_audit', 'compute_diff'], 'auto_poc': ['validate_with_poc_silent']}.items():
            mod = ModuleType(name)
            for attr in attrs:
                setattr(mod, attr, Mock())
            modules[name] = mod
        for name in ('hierarchical_base', 'hierarchical_audit', 'orchestrator', 'audit_service', 'multiaudit'):
            modules[name] = ModuleType(name)
        modules['multiaudit'].multi_audit = Mock()
        modules['multiaudit'].DEFAULT_TEAM = []
        patch.dict(sys.modules, modules).start()
        self.base = load_module('hierarchical_base', 'hierarchical_base.py')
        self.audit = load_module('hierarchical_audit', 'hierarchical_audit.py')
        self.svc = load_module('audit_service', 'audit_service.py')
        self.orch = load_module('orchestrator', 'orchestrator.py')
        self.console = display.console
        self.context = HierarchicalExecutionContext(self.service, support_variant=VARIANT)
        self.calls = []
        self.failed = set()
        self.long = set()
        self.base.call_model_with_fallback = self.model
        self.output = []
        self.cli = CLIExecutionContext(self.service, read=lambda _: '', write=self.output.append,
                                      support_variant=VARIANT)

    def exercise_hierarchical_row(self, row):
        chain = self.cli.begin(row, 'hierarchical', source=row)
        result = self.cli.execute(chain, row, 'hierarchical', CODE, 'T.sol')
        self.assertEqual(result['disposition'], 'RELEASED', result)
        self.assertEqual({r['row_id'] for r in self.cli.records if r['kind'] == 'result'}, {row})
        self.assertTrue(result['run_id'])


def autopoc_test(row):
    def test(self):
        self.exercise_autopoc_flag(row)
    return test


def hierarchy_test(row):
    def test(self):
        self.exercise_hierarchical_row(row)
    return test


for row in ('FQ02', 'FQ07', 'FQ12'):
    setattr(AutoPoCCLITests, 'test_' + row + '_approved_autopoc', autopoc_test(row))
for row in ('I09', 'I10', 'FQ04', 'FQ09', 'FQ14'):
    setattr(HierarchicalCLITests, 'test_' + row + '_real_graph', hierarchy_test(row))
