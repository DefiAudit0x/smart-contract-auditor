"""Offline Hierarchical integration with isolated protected evidence stores."""
from dataclasses import replace, FrozenInstanceError
import hashlib
import json
from pathlib import Path
import sys
from types import ModuleType
from unittest.mock import Mock, patch

from tests.test_w1_api_integration import Harness, load_module, VARIANT
from w1.duties import MARKER, validate_summary
from w1.hierarchical import HierarchicalExecutionContext
from w1.models import CompletionState, Kind, Status
from w1.transport import AttemptSeries

CODE = 'contract T { uint x; }'


def metadata(text):
    return json.loads(text.split('\n', 1)[0][len(MARKER):])


class HierarchicalTests(Harness):
    def setUp(self):
        super().setUp()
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

    def model(self, prompt, timeout=0, model_chain=None, observation=None):
        if observation is None:
            return 'legacy model report'
        stage = observation.stage
        self.calls.append((stage.duty, stage.participant))
        payload = json.dumps({'model': stage.participant, 'prompt': prompt})
        with AttemptSeries(observation).attempt(payload, stage.participant) as attempt:
            if stage.duty in self.failed or (stage.duty, stage.participant) in self.failed:
                raise TimeoutError('controlled timeout')
            text = ('# ' + stage.duty + '\n' + '\n'.join('## ' + str(n) + ' ' + hashlib.sha256(str(n).encode()).hexdigest() * 2 for n in range(40))) if stage.duty in self.long else 'Result for ' + stage.duty
            attempt.outcome = 'success'
            attempt.response(text)
            return text

    def auditor(self, context=None):
        auditor = self.base.HierarchicalAuditor(self.audit.LAYER1_AGENTS, self.audit.LAYER2_AGENTS,
                                              execution_context=context)
        auditor._progress_iter = lambda items, desc: items
        return auditor

    def run_base(self):
        return self.auditor(self.context).run(CODE)

    def test_legacy_base_tuple_console_and_checkpoint(self):
        with patch.object(self.base.time, 'time', return_value=123):
            auditor = self.auditor()
            first = auditor.run(CODE)
            path = Path(sys.modules['config'].PROGRESS_FILE)
            checkpoint = path.read_bytes()
            files = {p.name: p.read_bytes() for p in path.parent.iterdir()}
            self.assertEqual(first[2], 'legacy model report')
            self.assertEqual(auditor.run(CODE), first)
            self.assertEqual(path.read_bytes(), checkpoint)
            self.assertEqual(files, {p.name: p.read_bytes() for p in path.parent.iterdir()})
            self.assertEqual(self.console.rule.call_count, 4)

    def test_legacy_audit_exact_attachments(self):
        self.audit.HierarchicalAuditor = Mock()
        self.audit.HierarchicalAuditor.return_value.run.return_value = ({}, {}, 'critic')
        result = self.audit.hierarchical_audit(CODE)
        self.assertEqual(result, 'critic\n\n---\n\n## Attachments\n\nfixture analyze_opcodes\nfixture analyze_storage_single\nfixture analyze_inheritance\n')
        self.assertEqual(self.audit.hierarchical_audit(CODE, execution_context=None), result)
        self.assertNotIn('execution_context', self.audit.HierarchicalAuditor.call_args.kwargs)

    def test_legacy_wrappers_and_opt_in_forwarding(self):
        for module, fn in ((self.orch, lambda **kw: self.orch.dispatch_analysis(CODE, 'hierarchical', **kw)),
                           (self.svc, lambda **kw: self.svc.AuditService.run_hierarchical(CODE, **kw))):
            module.hierarchical_audit = Mock(return_value='legacy')
            self.assertEqual(fn(), 'legacy')
            module.hierarchical_audit.assert_called_once_with(CODE, 'Protocol', '', focus='')
            fn(execution_context=self.context)
            self.assertIs(module.hierarchical_audit.call_args.kwargs['execution_context'], self.context)

    def test_happy_every_participant_and_ordered_stage(self):
        _, _, text = self.run_base()
        self.assertTrue(self.context.outcome.complete, self.context.outcome.profile_completion)
        self.assertEqual(metadata(text)['disposition'], 'RELEASED')
        for i in self.context.declaration.required:
            r = self.context.records[i]
            self.assertEqual(r.completion.state, CompletionState.COMPLETE)
            self.assertEqual(r.match.match_status.status, Status.MATCH, r.match.match_status)
            self.assertEqual(r.delivery.disposition, 'RELEASED')
        self.assertEqual([k for k, m in self.calls if k in ('investigator', 'skeptic', 'critic')], ['investigator', 'skeptic', 'critic'])

    def test_layer1_failure_is_not_result(self):
        self.failed.add('security')
        _, _, text = self.run_base()
        r = self.context.records[0]
        self.assertEqual(r.completion.state, CompletionState.FAILED)
        self.assertIsNone(r.result)
        self.assertIsNotNone(r.failure_reason)
        self.assertFalse(self.context.outcome.complete)
        for i in self.context.declaration.required[3:]:
            self.assertTrue(any('omission' in p for p in self.context.runs[i].problems))
        self.assertNotIn('Result for', text)

    def test_failed_critic_observed_merge_with_incomplete_marker(self):
        self.failed.add('critic')
        _, _, text = self.run_base()
        self.assertEqual(metadata(text)['profile_completion'], 'Incomplete Profile')
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')
        self.assertIn('Auto-merged report', self.context.outcome.report)
        self.assertIsNone(self.context.records[self.context.downstream].result)

    def test_unverified_count_checkpoint_never_accepted(self):
        auditor = self.auditor(self.context)
        bad = {a['name']: '(failed)' for a in self.audit.LAYER1_AGENTS}
        auditor._save_progress(auditor._progress_key('layer1', CODE), bad)
        auditor.run(CODE)
        self.assertEqual(len(self.calls), 6)
        self.assertIn('UNVERIFIED', str(self.context.checkpoint_events))
        self.assertTrue(all(r.result.text != '(failed)' for r in self.context.records if r.result))

    def test_bound_checkpoint_restores_without_model_calls(self):
        self.run_base()
        cp = self.context.export_checkpoint()
        self.assertEqual(len(cp.entries), 6)
        self.context = HierarchicalExecutionContext(self.service, support_variant=VARIANT, checkpoint=cp)
        self.calls.clear()
        self.run_base()
        self.assertEqual(self.calls, [])
        self.assertTrue(self.context.outcome.complete, self.context.outcome.profile_completion)

    def test_checkpoint_wrong_context_roster_source_rejected(self):
        self.run_base()
        cp = self.context.export_checkpoint()
        for code, extra in ((CODE + '//changed', ''), (CODE, 'changed context')):
            context = HierarchicalExecutionContext(self.service, support_variant=VARIANT, checkpoint=cp)
            with self.assertRaises(ValueError):
                self.auditor(context).run(code, extra)
        changed = [dict(a) for a in self.audit.LAYER1_AGENTS]
        changed[0]['prompt'] += 'changed'
        with self.assertRaises(ValueError):
            HierarchicalExecutionContext(self.service, support_variant=VARIANT, checkpoint=cp).start_hierarchy(
                CODE, changed, self.audit.LAYER2_AGENTS)

    def test_corrupt_checkpoint_entry_rerun(self):
        self.run_base()
        cp = self.context.export_checkpoint()
        entry = cp.entries[0]
        cp = replace(cp, entries=(replace(entry, preserved_ref='missing'),) + cp.entries[1:])
        self.context = HierarchicalExecutionContext(self.service, support_variant=VARIANT, checkpoint=cp)
        self.calls.clear()
        self.run_base()
        self.assertEqual(self.calls, [('security', 'fixture-primary')])
        self.assertIn('UNVERIFIED', str(self.context.checkpoint_events))

    def test_truncated_previous_output_cannot_complete(self):
        self.long.add('investigator')
        self.run_base()
        i = self.context._agent_indices[2, 'skeptic'][0]
        self.assertTrue(any('truncated' in p for p in self.context.runs[i].problems))
        self.assertNotEqual(self.context.records[i].delivery.disposition, 'RELEASED')
        self.assertFalse(self.context.outcome.complete)

    def test_summary_role_cannot_satisfy_source_or_upstream(self):
        self.run_base()
        slot = self.context.declaration.stages[self.context.downstream]
        summary = next(o for o in slot.obligations if o.kind == Kind.SUMMARY)
        self.assertEqual(validate_summary(summary, slot), summary)
        for o in slot.obligations:
            if o.kind in (Kind.SOURCE, Kind.UPSTREAM):
                with self.assertRaises(ValueError):
                    validate_summary(o, slot)
        self.assertTrue(self.context.summary.producers)
        self.assertTrue(all(o.role == 'entire-producing-stage-result' for o in slot.obligations if o.kind == Kind.UPSTREAM))

    def test_summary_truncation_recorded(self):
        self.long.add('security')
        self.run_base()
        self.assertTrue(self.context.summary.known_omissions)
        self.assertFalse(self.context.outcome.complete)

    def test_static_failures_have_no_content_artifact(self):
        for name in ('storage', 'inheritance'):
            with self.subTest(name=name):
                self.context = HierarchicalExecutionContext(self.service, support_variant=VARIANT)
                attr = 'analyze_storage_single' if name == 'storage' else 'analyze_inheritance'
                with patch.object(self.audit, attr, side_effect=RuntimeError('controlled failure')):
                    text = self.audit.hierarchical_audit(CODE, execution_context=self.context)
                r = self.context.records[self.context._aux_indices[name]]
                self.assertEqual(r.completion.state, CompletionState.FAILED)
                self.assertIsNone(r.result)
                self.assertFalse(self.context.outcome.complete)
                self.assertNotIn('Failed.\n', text)
                self.assertNotIn('Failed.', self.context.outcome.report)

    def test_audit_attachments_bound_not_analysis(self):
        text = self.audit.hierarchical_audit(CODE, execution_context=self.context)
        self.assertTrue(self.context.outcome.complete, self.context.outcome.profile_completion)
        self.assertIn('## Attachments', text)
        self.assertEqual(len(self.context.attachments), 3)
        for name in ('opcode', 'storage', 'inheritance'):
            self.assertEqual(self.context.records[self.context._aux_indices[name]].match.match_status.status, Status.MATCH)

    def test_preservation_failure_no_complete_claim(self):
        with patch.object(self.service, 'put', side_effect=OSError('controlled store outage')):
            _, _, text = self.run_base()
        self.assertFalse(self.context.outcome.complete)
        self.assertEqual(metadata(text)['disposition'], 'WITHHELD')
        self.assertTrue(all(r.delivery.disposition == 'WITHHELD' for r in self.context.records))

    def test_unknown_boundary_not_complete(self):
        self.service.boundary_observer = None
        self.run_base()
        self.assertFalse(self.context.outcome.complete)
        self.assertTrue(all(r.match.match_status.status != Status.MATCH for r in self.context.records))

    def test_fallback_separate_attempt_original_failed(self):
        self.failed.add(('security', 'fixture-primary'))
        self.run_base()
        first, second = self.context.records[:2]
        self.assertEqual(first.completion.state, CompletionState.FAILED)
        self.assertEqual(second.completion.state, CompletionState.COMPLETE)
        self.assertEqual(first.duty_id, second.duty_id)
        self.assertEqual(second.fallback_for, first.completion.stage.attempt)
        self.assertFalse(self.context.outcome.complete)

    def test_roster_cannot_mutate_after_start(self):
        auditor = self.auditor(self.context)
        self.context.start_hierarchy(CODE, auditor.layer1_agents, auditor.layer2_agents)
        auditor.layer1_agents = [dict(a) for a in auditor.layer1_agents]
        auditor.layer1_agents[0]['name'] = 'changed'
        with self.assertRaises(ValueError):
            auditor.run_layer1(CODE)
        with self.assertRaises(FrozenInstanceError):
            self.context.roster.participants[0].name = 'changed'

    def test_other_dispatch_ignores_context(self):
        self.orch.analyze_opcodes = Mock(return_value='opcode')
        self.assertEqual(self.orch.dispatch_analysis(CODE, 'opcodes', execution_context=self.context), 'opcode')
        self.orch.analyze_opcodes.assert_called_once_with(CODE)

    def test_required_source_or_upstream_cannot_be_removed(self):
        self.context.start_hierarchy(CODE, self.audit.LAYER1_AGENTS, self.audit.LAYER2_AGENTS)
        declaration = self.context.declaration
        for index, kind in ((0, Kind.SOURCE), (self.context.downstream, Kind.UPSTREAM)):
            slots = list(declaration.stages)
            slot = slots[index]
            slots[index] = replace(slot, obligations=tuple(o for o in slot.obligations if o.kind != kind))
            with self.assertRaises(ValueError):
                replace(declaration, stages=tuple(slots))
        with self.assertRaises(ValueError):
            replace(declaration, required=declaration.required[:-1])

    def test_supplied_context_is_required_by_crucible(self):
        self.auditor(self.context).run(CODE, extra_context='fixture required context')
        self.assertTrue(self.context.outcome.complete, self.context.outcome.profile_completion)
        for i in self.context.declaration.required[3:]:
            slot = self.context.declaration.stages[i]
            self.assertTrue(any(o.kind == Kind.CONTEXT and o.required for o in slot.obligations))

    def test_known_source_clip_blocks_before_work(self):
        text = self.auditor(self.context).run(CODE + 'x' * 3100)[2]
        self.assertEqual(self.calls, [])
        self.assertEqual(metadata(text)['profile_completion'], 'Incomplete Profile')
        self.assertIn('source omission', str(self.context.outcome.profile_completion.blockers))

    def test_external_tool_observation_remains_unknown(self):
        self.audit.tool_available = Mock(side_effect=lambda name: name == 'slither')
        self.audit.run_external_analyzers = Mock(return_value=[])
        self.audit.hierarchical_audit(CODE, execution_context=self.context)
        r = self.context.records[self.context._aux_indices['slither']]
        self.assertEqual(r.completion.state, CompletionState.UNKNOWN)
        self.assertNotEqual(r.delivery.disposition, 'RELEASED')
        self.audit.run_external_analyzers.assert_called_once_with(CODE, tools=['slither'])
        absent = self.context.records[self.context._aux_indices['mythril']]
        self.assertEqual(absent.completion.state, CompletionState.BLOCKED)
        self.assertIsNone(absent.result)

    def test_static_failure_sentinel_not_result(self):
        self.audit.analyze_storage_single = Mock(return_value='## Storage Analysis\n\nFailed.\n')
        self.audit.hierarchical_audit(CODE, execution_context=self.context)
        r = self.context.records[self.context._aux_indices['storage']]
        self.assertEqual(r.completion.state, CompletionState.FAILED)
        self.assertIsNone(r.result)
        self.assertFalse(self.context.outcome.complete)

    def test_late_result_preservation_failure_withholds_every_record(self):
        put = self.service.put
        def preserve(run, value, attempt='orchestration'):
            if isinstance(value, str) and '"type": "StageRun"' in value:
                raise OSError('controlled late preservation failure')
            return put(run, value, attempt)
        with patch.object(self.service, 'put', side_effect=preserve):
            self.run_base()
        self.assertFalse(self.context.outcome.complete)
        self.assertTrue(self.context.preservation_failures)
        self.assertTrue(all(r.delivery.disposition == 'WITHHELD' for r in self.context.records))

    def test_changed_producer_invalidates_restored_consumers(self):
        self.run_base()
        cp = self.context.export_checkpoint()
        cp = replace(cp, entries=cp.entries[1:])
        self.context = HierarchicalExecutionContext(self.service, support_variant=VARIANT, checkpoint=cp)
        original = self.model
        def changed(prompt, **kwargs):
            obs = kwargs['observation']
            if obs.stage.duty == 'security':
                self.calls.append(('security', obs.stage.participant))
                payload = json.dumps({'model': obs.stage.participant, 'prompt': prompt})
                with AttemptSeries(obs).attempt(payload, obs.stage.participant) as attempt:
                    text = 'Changed current security result'
                    attempt.outcome = 'success'
                    attempt.response(text)
                    return text
            return original(prompt, **kwargs)
        self.base.call_model_with_fallback = changed
        self.calls.clear()
        self.run_base()
        self.assertEqual([k for k, _ in self.calls], ['security', 'investigator', 'skeptic', 'critic'])
        self.assertTrue(self.context.outcome.complete, self.context.outcome.profile_completion)
