"""Offline participant accounting integration, with real pipeline/context/G2.

Imports of unrelated application services are replaced; no server or provider.
"""
from dataclasses import FrozenInstanceError, replace
import importlib.util
import json
from pathlib import Path
import sys
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

from tests.test_w1_api_integration import Harness, ROOT, load_module, VARIANT
from w1.duties import (MARKER, MultiRecord, ParallelRecord, ParticipantExecutionContext,
                       validate_profile, validate_summary)
from w1.models import CompletionState, Kind, Obligation, Status
from w1.snapshot import digest
from w1.transport import AttemptSeries

CODE = 'contract T { uint x; }'


def metadata(text):
    return json.loads(text.split('\n', 1)[0][len(MARKER):])


class DutiesTests(Harness):
    def setUp(self):
        super().setUp()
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

    def fake_model(self, model_id, prompt, timeout=0, *, observation=None):
        self.calls.append((model_id, prompt))
        discussion = "leading a team" in prompt
        validation = 'You are a strict validator.' in prompt
        serialized = json.dumps({'model': model_id, 'messages': [{'role': 'user', 'content': prompt}]})
        series = AttemptSeries(observation)
        with series.attempt(serialized, model_id) as obs:
            if model_id in self.fail_models or discussion and self.fail_discussion:
                raise TimeoutError('fixture timed out')
            result = ('Unified fixture result' if discussion else ('v' * 2200 if self.long_validated else 'Validated fixture result') if validation else
                      ('z' * 2200 if self.long_analyst else 'Analyst fixture result'))
            obs.outcome = 'success'
            obs.response(result)
            return result

    def run_multi(self, team=None):
        return self.multi.multi_audit(CODE, team, execution_context=self.context)

    def run_parallel(self, failed=None, reverse=False):
        def parallel(items):
            results = []
            for item in items:
                try:
                    if item['label'] == failed:
                        raise TimeoutError('fixture worker timeout')
                    result = self.fake_model(item['model_id'], item['prompt'], observation=item['observation'])
                    results.append((item['label'], result, None))
                except Exception as exc:
                    results.append((item['label'], None, str(exc)))
            return list(reversed(results)) if reverse else results
        sys.modules['agents'].run_parallel = parallel
        return self.orch.run_parallel_analysis(CODE, execution_context=self.context)

    def test_legacy_multi_exact_and_console(self):
        self.multi.analyze_code = Mock(return_value='analyst')
        self.multi.call_model = Mock(return_value='unified')
        first = self.multi.multi_audit(CODE)
        logs = self.console.mock_calls[:]
        self.console.reset_mock()
        self.assertEqual(self.multi.multi_audit(CODE, execution_context=None), first)
        self.assertEqual(self.console.mock_calls, logs)
        self.assertEqual(first, 'unified')
        self.multi.analyze_code.assert_called_with(CODE, model_key='nemotron-3-ultra')
        self.multi.call_model.assert_called_with('fixture-free', self.multi.call_model.call_args.args[1], timeout=300)

    def test_legacy_wrappers(self):
        self.orch.multi_audit = Mock(return_value='legacy multi')
        self.svc.multi_audit = Mock(return_value='legacy multi')
        self.assertEqual(self.orch.dispatch_analysis(CODE, 'multi'), 'legacy multi')
        self.assertEqual(self.svc.AuditService.run_multi(CODE), 'legacy multi')
        self.orch.multi_audit.assert_called_once_with(CODE, None)
        self.svc.multi_audit.assert_called_once_with(CODE, None)

    def test_legacy_parallel_exact(self):
        results = [('openrouter-free', 'one', None), ('qwen3-coder', None, 'oops')]
        sys.modules['agents'].run_parallel = Mock(return_value=results)
        expected = '# Parallel Analysis Report\n\n\n--- openrouter-free ---\none\n\n--- qwen3-coder ---\nFailed: oops\n'
        self.assertEqual(self.orch.run_parallel_analysis(CODE), (expected, results))
        self.assertTrue(all('observation' not in i for i in sys.modules['agents'].run_parallel.call_args.args[0]))

    def test_multi_happy(self):
        text = self.run_multi()
        self.assertEqual(metadata(text)['profile_completion'], 'Complete', self.context.outcome.profile_completion)
        self.assertEqual(metadata(text)['disposition'], 'RELEASED')
        self.assertTrue(self.context.outcome.complete)
        validate_profile(self.context.declaration, 'Multi')
        for index in self.context.declaration.required:
            record = self.context.records[index]
            self.assertEqual(record.completion.state, CompletionState.COMPLETE)
            self.assertEqual(record.match.match_status.status, Status.MATCH, record.match.match_status)
            self.assertEqual(record.delivery.disposition, 'RELEASED')
        downstream = self.context.records[self.context.downstream]
        self.assertEqual(downstream.completion.stage.stage, 'Discussion and synthesis')
        self.assertTrue(any(o.role == 'entire-producing-stage-result' for o in downstream.match.required_context.obligations))

    def test_failed_analyst_fallback_attributed(self):
        self.fail_models.add('fixture-qwen')
        text = self.run_multi()
        audit, validation = self.context._branches[1, False]
        fallback, fv = self.context._branches[1, True]
        original, replacement = self.context.records[audit], self.context.records[fallback]
        self.assertEqual(original.completion.state, CompletionState.FAILED)
        self.assertIn('timed out', original.failure_reason)
        self.assertEqual(replacement.completion.state, CompletionState.COMPLETE)
        self.assertEqual(replacement.fallback_for, original.completion.stage.attempt)
        self.assertEqual(replacement.duty_id, original.duty_id)
        self.assertNotEqual(replacement.completion.stage.participant, original.completion.stage.participant)
        self.assertFalse(self.context.outcome.complete)
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')
        self.assertNotIn('Unified fixture result', text)

    def test_all_analysts_fail_no_discussion(self):
        self.fail_models.update(x['id'] for x in self.config.FREE_MODELS.values())
        text = self.run_multi()
        self.assertFalse(any('leading a team' in prompt for _, prompt in self.calls))
        self.assertEqual(self.context.records[self.context.downstream].completion.state, CompletionState.UNATTEMPTED)
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')
        self.assertFalse(self.context.outcome.complete)

    def test_discussion_failure_merge_is_observed_not_result(self):
        self.fail_discussion = True
        text = self.run_multi()
        self.assertEqual(metadata(text)['profile_completion'], 'Incomplete Profile')
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')
        for index in (self.context.downstream, self.context.retry):
            self.assertEqual(self.context.records[index].completion.state, CompletionState.FAILED)
            self.assertIsNone(self.context.records[index].result)
        self.assertIn('Multi-Model Report (without discussion)', self.context.outcome.report)
        self.assertNotIn('Analyst fixture result', text)

    def test_parallel_happy(self):
        text, results = self.run_parallel(reverse=True)
        self.assertTrue(self.context.outcome.complete, self.context.outcome.profile_completion)
        self.assertEqual(metadata(text)['disposition'], 'RELEASED')
        self.assertIsInstance(self.context.declaration, ParallelRecord)
        self.assertEqual(self.context.records[self.context.downstream].delivery.disposition, 'RELEASED')
        self.assertEqual(len(results), 3)

    def test_parallel_failure_is_not_result(self):
        text, results = self.run_parallel('qwen3-coder')
        record = self.context.records[self.context._workers[1]]
        self.assertEqual(record.completion.state, CompletionState.FAILED)
        self.assertIsNone(record.result)
        self.assertIn('worker timeout', record.failure_reason)
        self.assertEqual(metadata(text)['profile_completion'], 'Incomplete Profile')
        self.assertEqual(self.context.records[self.context.downstream].delivery.disposition, 'WITHHELD')
        self.assertNotIn('Failed: ', text)
        self.assertTrue(all(result is None for _, result, _ in results))

    def test_profiles_refuse_cross_use_and_roster_frozen(self):
        self.run_multi(['qwen3-coder'])
        multi = self.context.declaration
        with self.assertRaises(ValueError):
            validate_profile(multi, 'Parallel')
        with self.assertRaises(FrozenInstanceError):
            multi.roster.participants = ()
        self.context = ParticipantExecutionContext(self.service, support_variant=VARIANT)
        self.run_parallel()
        with self.assertRaises(ValueError):
            validate_profile(self.context.declaration, 'Multi')
        self.assertNotEqual(self.context.declaration.roster, multi.roster)
        with self.assertRaises(ValueError):
            replace(multi, required=multi.required[1:])
        with self.assertRaises(ValueError):
            replace(multi, roster=self.context.declaration.roster)
        with self.assertRaises(ValueError):
            self.context.start('Parallel', CODE, ('qwen3-coder',))

    def test_summary_only_predeclared_derived_role(self):
        self.run_multi(['qwen3-coder'])
        declaration = self.context.declaration.stages[self.context.downstream]
        summary = Obligation('summary', Kind.SUMMARY, None, True, None, None, None, 'comparison overview')
        declared = replace(declaration, obligations=declaration.obligations + (summary,))
        self.assertEqual(validate_summary(summary, declared), summary)
        with self.assertRaises(ValueError):
            validate_summary(summary, declaration)
        for kind in (Kind.SOURCE, Kind.UPSTREAM):
            wrong = replace(summary, kind=kind)
            with self.assertRaises(ValueError):
                validate_summary(wrong, replace(declaration, obligations=(wrong,)))

    def test_preservation_failure_blocks_all_delivery(self):
        original = self.service.put
        def broken(run, value, attempt='orchestration'):
            if 'fixture result' in str(value):
                raise OSError('fixture preservation failed')
            return original(run, value, attempt)
        with patch.object(self.service, 'put', side_effect=broken):
            text = self.run_multi()
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')
        self.assertFalse(self.context.outcome.complete)
        self.assertTrue(all(r.delivery.disposition == 'WITHHELD' for r in self.context.records))

    def test_missing_boundary_prevents_complete(self):
        self.service.boundary_observer = None
        text = self.run_multi()
        self.assertFalse(self.context.outcome.complete)
        self.assertEqual(metadata(text)['source_coverage'], 'INCONCLUSIVE')

    def test_full_upstream_required_despite_summary_prefix(self):
        self.long_validated = True
        self.run_multi(['qwen3-coder'])
        # Validated reports also must survive in full, regardless of prompt labels.
        record = self.context.records[self.context.downstream]
        self.assertTrue(any(o.role == 'entire-producing-stage-result' for o in record.match.required_context.obligations))
        self.assertNotEqual(record.match.match_status.status, Status.MATCH)
        self.assertFalse(self.context.outcome.complete)

    def test_dispatch_only_multi_receives_context(self):
        self.orch.multi_audit = Mock(return_value='marked')
        self.assertEqual(self.orch.dispatch_analysis(CODE, 'multi', execution_context=self.context), 'marked')
        self.orch.multi_audit.assert_called_once_with(CODE, None, execution_context=self.context)
        self.orch.analyze_code = Mock(return_value='audit')
        self.assertEqual(self.orch.dispatch_analysis(CODE, 'audit', execution_context=self.context), 'audit')
        self.orch.analyze_code.assert_called_once_with(CODE)
        self.svc.multi_audit = Mock(return_value='marked')
        self.assertEqual(self.svc.AuditService.run_multi(CODE, execution_context=self.context), 'marked')
        self.svc.multi_audit.assert_called_once_with(CODE, None, execution_context=self.context)

    def test_known_source_omission_blocks_before_work(self):
        text = self.multi.multi_audit('x' * 2001, execution_context=self.context)
        self.assertFalse(self.calls)
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')

    def test_filtered_duplicate_roster_occurrences_remain_distinct(self):
        self.run_multi(['invalid', 'qwen3-coder', 'qwen3-coder'])
        self.assertEqual(self.context.roster.participants, ('qwen3-coder', 'qwen3-coder'))
        first = self.context.records[self.context._branches[0, False][0]]
        second = self.context.records[self.context._branches[1, False][0]]
        self.assertNotEqual(first.completion.stage.attempt, second.completion.stage.attempt)


    def test_discussion_merge_released_only_with_bound_consent(self):
        from w1.consent import confirm, RELEASE
        self.fail_discussion = True
        text = self.run_multi(['qwen3-coder'])
        disclosure = self.context.disclosure
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')
        self.assertIsNotNone(disclosure.subset)
        self.assertFalse(disclosure.source_limited)
        self.assertTrue(disclosure.profile_limited)
        grants = tuple(confirm(disclosure, disclosure_id=disclosure.identity, dimension=dimension,
            action=RELEASE, actor=self.service.actor, confirmation_ref='fixture-deliberate-' + dimension,
            sequence=i + 1) for i, dimension in enumerate(('source', 'profile')))
        released = self.context.release(authorizations=grants)
        self.assertEqual(metadata(released)['disposition'], 'LIMITED ANALYSIS')
        self.assertIn('Multi-Model Report (without discussion)', released)
        self.assertFalse(self.context.outcome.complete)
        self.assertEqual(metadata(self.context.release())['disposition'], 'WITHHELD')

    def test_failure_before_analyzer_context_is_recorded(self):
        self.multi.analyze_code = Mock(side_effect=TimeoutError('fixture callback timeout'))
        self.run_multi(['qwen3-coder'])
        for fallback in (False, True):
            index = self.context._branches[0, fallback][0]
            record = self.context.records[index]
            self.assertEqual(record.completion.state, CompletionState.FAILED)
            self.assertIn('TimeoutError', record.failure_reason)
            self.assertIsNone(record.match.final_analyzer_input)

    def test_timeout_transport_retains_original_identity(self):
        self.fail_models.add('fixture-qwen')
        self.run_multi(['qwen3-coder'])
        record = self.context.records[self.context._branches[0, False][0]]
        self.assertTrue(record.transport)
        self.assertTrue(all(t.outcome == 'timeout' for t in record.transport))
        self.assertTrue(all(t.stage == record.completion.stage for t in record.transport))

    def test_missing_and_duplicate_parallel_results_are_failures(self):
        sys.modules['agents'].run_parallel = lambda items: [(items[0]['label'], 'unobserved result', None)] * 2
        text, results = self.orch.run_parallel_analysis(CODE, execution_context=self.context)
        self.assertTrue(all(self.context.records[i].completion.state == CompletionState.FAILED for i in self.context._workers))
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')

    def test_result_digest_mismatch_blocks_match(self):
        original = self.fake_model
        def changed(model, prompt, timeout=0, *, observation=None):
            return original(model, prompt, timeout, observation=observation) + ' changed after transport'
        self.multi.call_model = changed
        text = self.run_multi(['qwen3-coder'])
        record = self.context.records[self.context.downstream]
        self.assertEqual(record.completion.state, CompletionState.COMPLETE)
        self.assertIsNone(record.match.final_analyzer_input)
        self.assertNotEqual(record.match.match_status.status, Status.MATCH)
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')

    def test_undeclared_variant_prevents_profile_complete(self):
        self.context = ParticipantExecutionContext(self.service)
        text = self.run_multi(['qwen3-coder'])
        self.assertFalse(self.context.outcome.complete)
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')

    def test_required_import_context_blocks_before_provider(self):
        text = self.multi.multi_audit('import "missing.sol"; contract T {}', execution_context=self.context)
        self.assertFalse(self.calls)
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')
        self.assertTrue(self.context.outcome.storage_valid)
        self.assertIn('required context', ' '.join(self.context.outcome.profile_completion.blockers))

    def test_final_delivery_preservation_failure_is_sticky(self):
        original = self.service.put
        def fail_delivery(run, value, attempt='orchestration'):
            if isinstance(value, str) and '"type": "Delivery"' in value:
                raise OSError('fixture final delivery failure')
            return original(run, value, attempt)
        with patch.object(self.service, 'put', side_effect=fail_delivery):
            text = self.run_multi(['qwen3-coder'])
        self.assertFalse(self.context.outcome.complete)
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')
        self.assertEqual(metadata(self.context.release())['disposition'], 'WITHHELD')

    def test_dependency_read_failure_withholds(self):
        original = self.service.check
        def broken(refs):
            if len(refs) > 1:
                raise OSError('fixture dependency failure')
            return original(refs)
        with patch.object(self.service, 'check', side_effect=broken):
            text = self.run_multi(['qwen3-coder'])
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')
        self.assertFalse(self.context.outcome.complete)

if __name__ == '__main__':
    unittest.main()
