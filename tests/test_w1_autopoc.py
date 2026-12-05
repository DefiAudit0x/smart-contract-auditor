"""Offline Phase 6 checks. Docker/provider observations are controlled fixtures.

No mocked observation constitutes production toolchain or route qualification.
"""
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

from tests.test_w1_api_integration import Harness, load_module, VARIANT
from w1.autopoc import (
    APPROVAL, APPROVED_REV, OUTCOMES, EXECUTION_BLOCKED, STAGE_FAILURE,
    SEVERITY_UNRESOLVED, UNRESOLVED, Adjudication, Assertions,
    AutoPoCExecutionContext, Classification, CommandObservation, Environment,
    ExecutionEvidence, Interpretation, Resumption, SuppliedFile, Target,
    TestObservation, VerificationContract, VerificationJob)
from w1.models import CompletionState, Region
from w1.snapshot import artifact
from w1.transport import AttemptSeries

CODE = 'contract T { function withdraw() external {} }'
IMAGE = 'sha256:' + 'a' * 64


def environment(harness=True):
    files = (SuppliedFile('src/T.sol', CODE.encode(), 'source', 'submission'),
             SuppliedFile('project.conf', b'supplied settings', 'configuration', 'user-config'))
    if harness:
        files += (SuppliedFile('test/Attack.t.sol', b'supplied harness', 'harness', 'user-harness'),)
    return Environment(files, 'project.conf', ('project.conf',), 'target-selected project',
        'supplied-compiler', 'fixture-version', ('compiler', '--version'), 'fixture-version', (),
        'supplied-build-settings', 'supplied-test-settings', 'supplied-runtime', IMAGE,
        ('local simulated funds; unauthorized actor',), ('user-supplied local image manifest',),
        (('build', 'target-and-harness'),), ('discover',), (('test', 'attack'),),
        'build command covers supplied source and harness')


def assertions():
    return Assertions('unauthorized withdraw', 'protected balance', 'theft-or-loss',
                      ('attack',), ('balance',), 'exercise claimed causal path')


def evidence(outcome='inconclusive', refinement=None, tests=('attack',), unavailable=None):
    return ExecutionEvidence(tests, tuple(TestObservation(t, 'unauthorized call reached',
        (('balance', 'observed', 'fixture state trace'),)) for t in tests),
        Interpretation(outcome, refinement or outcome, 'reasoned scoped conclusion', ('trace',),
                       ('positive contradiction',) if refinement == 'refuted to the supported extent' else ()),
        ('actual configuration/compiler/harness trace',), 'full observed execution trace', unavailable)


def decision(**changes):
    c = Classification('Critical', 'fixture-critic', 'Self-critique / Critic', 'time',
                       'whole finding assessed', ('source evidence',))
    d = Adjudication(c, True, 'whole finding', 'unauthorized call drains balance',
        (Region('source', 0, len(CODE)),), ('simulated local funds',), True, 'theft-or-loss',
        None, None, False, (), True, True, True, None, ())
    return replace(d, **changes)


class AutoPoCTests(Harness):
    def setUp(self):
        super().setUp()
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

    def make_context(self, **options):
        args = dict(source_path='src/T.sol', participants=('audit', 'validate', 'critic'),
            context_assessment='supplied local source; context explicitly assessed',
            environment_rules='supplied configuration only; offline immutable image; no retrieval',
            observer_identity='fixture-execution-observer', execution_observer=lambda *a: evidence(),
            support_variant=VARIANT, stage_call=self.model,
            target_plans={i: (environment(), assertions()) for i in ('a', 'b')})
        args.update(options)
        return AutoPoCExecutionContext(self.service, **args)

    def model(self, model, prompt, observation):
        self.prompts.append(prompt)
        if model == self.fail_stage:
            raise TimeoutError('controlled required-stage failure')
        rows = []
        for i in self.rows:
            row = dict(id=i, text='whole finding ' + i, severity='Critical', reason='causal assessment',
                       evidence=['source trace'])
            if model == 'critic':
                row.update(accepted=True, whole_finding=row['text'], causal_path='unauthorized withdrawal',
                    source_evidence=[dict(artifact_id=observation.run_id + ':source:text', start=0, end=len(CODE))],
                    assumptions=['local simulated funds'], unauthorized_actor=True, impact='theft-or-loss',
                    legitimately_held_privileges=False, disagreement_resolved=True,
                    source_bound=True, locally_testable=True)
                row.update(self.critique_changes)
            rows.append(row)
        if model == 'critic' and self.omit:
            rows = []
        text = json.dumps(dict(candidates=rows, reason='explicit population assessment', evidence=['whole source']))
        with AttemptSeries(observation).attempt(json.dumps({'model': model, 'prompt': prompt}), model) as obs:
            obs.outcome = 'success'
            obs.response(text)
        return text

    def command(self, workspace, image, argv, *, stage):
        if self.command_failure and stage == self.command_failure.stage:
            return self.command_failure
        return CommandObservation(stage, tuple(argv), 0,
            b'fixture-version' if stage == 'compiler' else b'full raw trace', b'full stderr', False)

    def run_auto(self):
        return self.orch.dispatch_analysis(CODE, 'autopoc', execution_context=self.context)

    def job(self, env=None, *, supplied=True):
        self.context.start_autopoc(CODE)
        target = Target('a', 'whole finding', ()).adjudicate(decision(), (artifact('source', CODE),))
        job = VerificationJob(self.context, target, env or environment(supplied), assertions())
        # Tests may remove temporary workspaces after assertions; production never does.
        return job

    def finish_job(self, job):
        result = job.finish()
        if job.workspace:
            import shutil
            self.addCleanup(shutil.rmtree, job.workspace)
        return result

    def test_full_dispatch_all_eligible_attempted(self):
        self.rows = ['a', 'b']
        text = self.run_auto()
        self.assertTrue(self.context.verification_complete, self.context.problems)
        self.assertEqual(len(self.context.attempts), 2)
        self.assertTrue(all(a.complete for a in self.context.attempts))
        self.assertEqual(self.context.outcome.profile_completion.status, 'Complete')
        self.assertIn('W1-RECORD:', text)
        self.assertNotIn('FALSE POSITIVE', text)
        for a in self.context.attempts:
            self.assertEqual([c.stage for c in a.commands], ['compiler', 'build', 'discover', 'test'])
            self.assertTrue(Path(a.workspace, 'test/Attack.t.sol').exists())
            self.assertTrue(self.service.check(a.artifact_refs).valid)
            import shutil
            self.addCleanup(shutil.rmtree, a.workspace)

    def test_omitted_candidate_never_disappears(self):
        self.omit = True
        self.run_auto()
        self.assertEqual([t.candidate_id for t in self.context.targets], ['a'])
        self.assertFalse(self.context.verification_complete)
        self.assertTrue(any('omitted candidates' in p for p in self.context.problems))

    def test_rejected_candidate_has_reasoned_disposition(self):
        self.critique_changes = dict(accepted=False)
        self.run_auto()
        self.assertEqual(self.context.targets[0].eligibility[-1].state, 'rejected')
        self.assertTrue(self.context.verification_complete)
        self.assertFalse(self.context.attempts)

    def test_proven_outside_domain_retains_critical(self):
        self.critique_changes = dict(locally_testable=False, domain_criterion='live RPC only',
                                     domain_evidence=['required live state demonstrated'])
        self.run_auto()
        t = self.context.targets[0]
        self.assertEqual(t.eligibility[-1].state, 'INELIGIBLE')
        self.assertEqual(t.classifications[-1].severity, 'Critical')
        self.assertTrue(self.context.verification_complete)

    def test_missing_eligibility_context_not_ineligible(self):
        self.critique_changes = dict(source_bound=None, locally_testable=None)
        self.run_auto()
        self.assertEqual(self.context.targets[0].eligibility[-1].state, UNRESOLVED)
        self.assertFalse(self.context.verification_complete)

    def test_missing_execution_context_still_attempted_and_blocked(self):
        self.context.target_plans = {}
        self.run_auto()
        self.assertEqual(len(self.context.attempts), 1)
        self.assertEqual(self.context.attempts[0].disposition, EXECUTION_BLOCKED)
        self.assertTrue(self.context.targets[0].attempt_required)
        self.assertFalse(self.context.outcome.complete)
        self.assertEqual(self.context.runs[3].completion.state, CompletionState.BLOCKED)
        with self.assertRaisesRegex(ValueError, 'already finalized'):
            self.context.verify('report', CODE)
        self.assertEqual(len(self.context.attempts), 1)

    def test_unresolved_disagreement_blocks(self):
        self.critique_changes = dict(disagreement_resolved=False)
        self.run_auto()
        self.assertEqual(self.context.targets[0].eligibility[-1].state, SEVERITY_UNRESOLVED)
        self.assertFalse(self.context.outcome.complete)

    def test_critic_failure_visible_no_fallback(self):
        self.fail_stage = 'critic'
        text = self.run_auto()
        self.assertFalse(self.context.outcome.complete)
        self.assertIn('WITHHELD', text)
        self.assertIn('required-stage failure', str(self.context.failures))

    def test_empty_population_complete_only_with_all_three_records(self):
        self.rows = []
        self.run_auto()
        self.assertTrue(self.context.verification_complete, self.context.problems)
        self.assertEqual(len(self.context.population_evidence), 3)
        self.assertFalse(self.context.attempts)
        self.assertTrue(self.context.outcome.complete)

    def test_empty_list_without_evidence_not_complete(self):
        self.context.start_autopoc(CODE)
        self.context._population('{"candidates": []}', 2)
        self.assertNotIn(2, self.context._parsed_stages)
        self.assertTrue(self.context.problems)

    def test_invalid_critique_retains_previous_population(self):
        self.context.start_autopoc(CODE)
        self.context._population(json.dumps({'candidates': [dict(id='a', text='finding', severity='Critical',
                                                               reason='reason', evidence=['source'])]}), 0)
        self.context._population('not JSON', 2)
        self.assertEqual(len(self.context.targets), 1)
        self.assertNotIn(2, self.context._parsed_stages)

    def test_malformed_row_cannot_hide_new_or_later_candidates(self):
        self.context.start_autopoc(CODE)
        self.context._population(json.dumps({'candidates': [
            dict(id='new', text='malformed decision'), dict(id='later', text='later decision')]}), 2)
        self.assertEqual([t.candidate_id for t in self.context.targets], ['new', 'later'])
        self.assertFalse(any(t.eligibility for t in self.context.targets))
        self.assertNotIn(2, self.context._parsed_stages)

    def test_full_source_and_context_in_every_prompt(self):
        long = CODE + '\n//' + 'x' * 5000
        context_art = artifact('dependency-context', 'required contextual material')
        self.context = self.make_context(required_context=(context_art,), target_plans={})
        self.context.analyze_and_critique(long)
        self.assertEqual(len(self.prompts), 3)
        self.assertTrue(all(long in p and context_art.text in p for p in self.prompts))
        self.assertIn('Entire upstream output:', self.prompts[2])

    def test_g0_blocks_unknown_context(self):
        self.context = self.make_context(context_assessment='UNRESOLVED required context')
        self.run_auto()
        self.assertFalse(self.prompts)
        self.assertFalse(self.context.outcome.complete)

    def test_generation_failure_not_completed(self):
        self.context = self.make_context(generator=Mock(side_effect=ValueError('generation failed')),
                                         generator_identity='fixture-generator')
        job = self.job(supplied=False)
        self.assertIsNone(job.generate(CODE))
        result = self.finish_job(job)
        self.assertFalse(result.complete)
        self.assertIn('generation failure', result.reason)
        self.context.generator.assert_called_once()

    def test_injected_generation_full_source_and_retained_harness(self):
        generated = SuppliedFile('test/Generated.t.sol', b'generated code', 'harness', 'attributed generator call')
        self.context = self.make_context(generator=Mock(return_value=(generated,)),
                                         generator_identity='fixture-generator')
        job = self.job(supplied=False)
        job.generate(CODE)
        job.execute()
        result = self.finish_job(job)
        self.assertTrue(result.complete)
        self.assertEqual(self.context.generator.call_args.args[1], CODE)
        self.assertEqual(Path(result.workspace, generated.path).read_bytes(), generated.content)
        self.assertIn(generated, result.environment.files)

    def test_missing_generator_is_context_blockage(self):
        job = self.job(supplied=False)
        self.assertIsNone(job.generate(CODE))
        self.assertEqual(self.finish_job(job).disposition, EXECUTION_BLOCKED)

    def test_build_failure_not_completed(self):
        self.command_failure = CommandObservation('build', ('build',), 1, b'build failed', b'diagnostic', False)
        job = self.job()
        job.generate(CODE)
        job.execute()
        result = self.finish_job(job)
        self.assertEqual(result.disposition, STAGE_FAILURE)
        self.assertEqual(len(result.commands), 2)

    def test_build_missing_dependency_is_context_blockage(self):
        self.context.execution_observer = lambda *a: evidence(unavailable='required offline dependency missing')
        self.command_failure = CommandObservation('build', ('build',), 1, b'', b'missing dependency', False)
        job = self.job()
        job.generate(CODE)
        job.execute()
        self.assertEqual(self.finish_job(job).disposition, EXECUTION_BLOCKED)

    def test_zero_matching_tests_not_completed(self):
        self.context.execution_observer = lambda *a: evidence(tests=())
        job = self.job()
        job.generate(CODE)
        job.execute()
        result = self.finish_job(job)
        self.assertFalse(result.complete)
        self.assertIn('zero matching tests', result.reason)

    def test_premature_interruption_not_inconclusive(self):
        self.command_failure = CommandObservation('test', ('test',), None, b'partial trace', b'', True)
        job = self.job()
        job.generate(CODE)
        job.execute()
        result = self.finish_job(job)
        self.assertFalse(result.complete)
        self.assertIsNone(result.evidence)
        self.assertEqual(result.commands[-1].stdout, b'partial trace')

    def test_completed_inconclusive_is_complete(self):
        job = self.job()
        job.generate(CODE)
        job.execute()
        result = self.finish_job(job)
        self.assertTrue(result.complete)
        self.assertEqual(result.evidence.interpretation.outcome, 'inconclusive')

    def test_failed_assertion_not_disproof_or_downgrade(self):
        self.command_failure = CommandObservation('test', ('test',), 1, b'assertion failed', b'', False)
        self.context.execution_observer = lambda *a: evidence(OUTCOMES[1], 'not reproduced')
        self.run_auto()
        self.assertTrue(self.context.attempts[0].complete)
        self.assertEqual(self.context.targets[0].classifications[-1].severity, 'Critical')
        import shutil
        self.addCleanup(shutil.rmtree, self.context.attempts[0].workspace)

    def test_successful_command_without_attack_work_insufficient(self):
        self.context.execution_observer = lambda *a: replace(evidence(),
            executed=(TestObservation('attack', 'unrelated work', (('unrelated', 'pass', 'trace'),)),))
        job = self.job()
        job.generate(CODE)
        job.execute()
        self.assertFalse(self.finish_job(job).complete)

    def test_actual_environment_evidence_required(self):
        self.context.execution_observer = lambda *a: replace(evidence(), environment_use_evidence=())
        job = self.job()
        job.generate(CODE)
        job.execute()
        self.assertFalse(self.finish_job(job).complete)

    def test_source_substitution_blocked(self):
        job = self.job()
        self.assertIsNone(job.generate(CODE + ' changed'))
        self.assertEqual(self.finish_job(job).disposition, EXECUTION_BLOCKED)

    def test_source_mutation_during_execution_invalidates_completion(self):
        job = self.job()
        job.generate(CODE)
        job.execute()
        Path(job.workspace, 'src/T.sol').write_text('changed target')
        result = self.finish_job(job)
        self.assertFalse(result.complete)
        self.assertIn('source changed', result.reason)

    def test_preserves_every_workspace_file_and_full_bytes(self):
        job = self.job()
        job.generate(CODE)
        blob = b'\x00\xff' + b'a' * 8000
        Path(job.workspace, 'generated-cache').write_bytes(blob)
        job.execute()
        result = self.finish_job(job)
        from w1.store import Purpose
        contents = [self.store.read_artifact(r, identity=self.service.actor, purpose=Purpose.REVIEW).content
                    for r in result.artifact_refs]
        self.assertIn(blob, contents)
        self.assertEqual(Path(job.workspace, 'generated-cache').read_bytes(), blob)

    def test_capture_failure_blocks_delivery(self):
        self.context.analyze_and_critique(CODE)
        with patch.object(self.service, 'put', side_effect=OSError('storage unavailable')):
            text = self.auto.validate_with_poc_silent('report', CODE, execution_context=self.context)
        self.assertIn('WITHHELD', text)
        self.assertFalse(self.context.outcome.complete)

    def test_resumption_preserves_failed_attempt_link(self):
        self.context.resumption = Resumption('prior-run', 'prior-attempt', 'retained-ref',
                                             ('supplied missing dependency',), 'explicit authorization')
        job = self.job()
        job.generate(CODE)
        result = self.finish_job(job)
        self.assertFalse(result.complete)
        self.assertEqual(result.prior_attempt, 'prior-attempt')
        self.assertEqual(result.change_evidence, ('supplied missing dependency',))
        with self.assertRaises(ValueError):
            job.finish()

    def test_same_attempt_cannot_generate_or_execute_twice(self):
        job = self.job()
        job.generate(CODE)
        with self.assertRaises(ValueError):
            job.generate(CODE)
        job.execute()
        with self.assertRaises(ValueError):
            job.execute()
        self.assertTrue(self.finish_job(job).complete)

    def test_fixed_stage_roster_cannot_be_reduced_or_substituted(self):
        self.context.start_autopoc(CODE)
        declaration = self.context.declaration
        with self.assertRaises(ValueError):
            replace(declaration, required=(0, 1, 2))
        with self.assertRaises(ValueError):
            replace(declaration, stages=declaration.stages[:3])
        with self.assertRaises(ValueError):
            replace(declaration, stages=(replace(declaration.stages[0],
                stage=replace(declaration.stages[0].stage, participant='substitute')),)
                + declaration.stages[1:])

    def test_no_live_rpc_mainnet_or_real_funds(self):
        for field in ('live_rpc', 'mainnet', 'real_funds'):
            with self.subTest(field=field):
                self.context = self.make_context()
                job = self.job(replace(environment(), **{field: True}))
                self.assertIsNone(job.generate(CODE))
                self.assertEqual(self.finish_job(job).disposition, EXECUTION_BLOCKED)

    def test_production_model_call_carries_observation(self):
        self.context = self.make_context(stage_call=None, target_plans={})
        self.transport.call_model = self.model_transport
        self.context.analyze_and_critique(CODE)
        self.assertEqual(self.context._parsed_stages, {0, 1, 2})
        self.assertTrue(all(r.transport for r in self.context.runs.values()))

    def model_transport(self, model, prompt, *, observation):
        return self.model(model, prompt, observation)

    def test_legacy_dispatch_and_silent_wrapper_exact(self):
        self.orch.analyze_code = Mock(return_value='initial')
        self.orch.self_critique = Mock(return_value='critique')
        with patch.object(self.orch, 'validate_with_poc_silent', return_value='legacy result') as validate:
            self.assertEqual(self.orch.dispatch_analysis(CODE, 'autopoc'), 'legacy result')
            validate.assert_called_once_with('critique', CODE)
        self.orch.analyze_code.assert_called_once_with(CODE)
        self.orch.self_critique.assert_called_once_with('initial', CODE)
        with patch.object(self.auto, 'validate_with_poc', return_value='legacy report') as validate:
            self.assertEqual(self.auto.validate_with_poc_silent('report', CODE), 'legacy report')
            validate.assert_called_once_with('report', CODE)

    def test_w1_silent_wrapper_never_legacy_fallback(self):
        with patch.object(self.context, 'verify', side_effect=ValueError('visible failure')):
            with self.assertRaisesRegex(ValueError, 'visible failure'):
                self.auto.validate_with_poc_silent('report', CODE, execution_context=self.context)

    def test_wrong_context_refused(self):
        with self.assertRaises(TypeError):
            self.orch.dispatch_analysis(CODE, 'autopoc', execution_context=object())


class RubricTests(unittest.TestCase):
    def target(self, d):
        return Target('candidate', 'whole finding', ()).adjudicate(d, (artifact('source', CODE),))

    def test_exact_normalized_critical(self):
        for severity in ('critical', 'CRITICAL', 'Critical '):
            with self.subTest(severity=severity):
                d = decision(classification=replace(decision().classification, severity=severity))
                t = self.target(d)
                self.assertEqual(t.eligibility[-1].state, SEVERITY_UNRESOLVED)
        self.assertTrue(self.target(decision()).attempt_required)

    def test_critical_causal_impact_requirements(self):
        for changes in (dict(causal_path=None), dict(source_evidence=()), dict(assumptions=()),
                        dict(unauthorized_actor=False), dict(legitimately_held_privileges=True),
                        dict(impact='permanent-freeze', no_authorized_recovery=False),
                        dict(impact='admin-owner-equivalent', controls_assets_or_security=False)):
            with self.subTest(changes=changes):
                self.assertEqual(self.target(decision(**changes)).eligibility[-1].state, SEVERITY_UNRESOLVED)

    def test_all_three_approved_impact_categories(self):
        for changes in (dict(impact='theft-or-loss'),
                        dict(impact='permanent-freeze', no_authorized_recovery=True),
                        dict(impact='admin-owner-equivalent', controls_assets_or_security=True)):
            self.assertEqual(self.target(decision(**changes)).eligibility[-1].state, 'Eligible')

    def test_missing_domain_evidence_never_ineligible(self):
        t = self.target(decision(locally_testable=False))
        self.assertEqual(t.eligibility[-1].state, UNRESOLVED)

    def test_reclassification_retains_history_and_missed_duty(self):
        t = self.target(decision())
        d = decision(classification=replace(decision().classification, severity='High', evidence=('new evidence',)))
        changed = t.reclassify(d, (artifact('source', CODE),), material_evidence=('new evidence',),
                              linked_attempt='missed-attempt', changed_context='correction', new_run='new-run')
        self.assertEqual(len(changed.classifications), 2)
        self.assertEqual(len(changed.decisions), 2)
        self.assertTrue(changed.attempt_required)
        self.assertEqual(changed.reclassification_links[0][1], 'missed-attempt')
        self.assertEqual(t.classifications[-1].severity, 'Critical')
        with self.assertRaises(ValueError):
            t.reclassify(d, (), material_evidence=(), linked_attempt='a', changed_context='c', new_run='r')

    def test_refutation_requires_positive_contradictory_evidence(self):
        with self.assertRaises(ValueError):
            Interpretation(OUTCOMES[1], 'refuted to the supported extent', 'reason', ('failed test',))
        self.assertEqual(evidence(OUTCOMES[1], 'refuted to the supported extent').interpretation.outcome, OUTCOMES[1])

    def test_approved_artifact_hashes_and_no_numeric_timeout(self):
        # The approved records live outside the repo; pin their owner-approved
        # hashes as literals so the test never depends on uncommitted files.
        self.assertEqual(APPROVAL, ('AUTOPOC-RUBRIC-APPROVAL-2026-12-05.md',
                                    '5963e63f35b4a119dd60d39e5c2dfb0a4b95226a197f863a47eba49ba65e6a28'))
        self.assertEqual(APPROVED_REV, ('AUTOPOC-RUBRIC-DRAFT-REV-2026-12-05.md',
                                        '40bc16465f5aef39fd8da2b43d2a58fd2b4fd4dc794b63a434254eeb9d8cc452'))
        c = VerificationContract('run', 'src/T.sol', 'snapshot', ('a', 'v', 'c'), (),
                                 'assessment', 'rules', 'observer', None)
        self.assertEqual(c.numeric_timeout, 'UNDECLARED')
        with self.assertRaises(ValueError):
            replace(c, numeric_timeout='120')

    def test_image_tags_and_path_escape_refused(self):
        with self.assertRaises(ValueError):
            replace(environment(), image_id='foundry:latest')
        with self.assertRaises(ValueError):
            SuppliedFile('../escape', b'data', 'source', 'user')


class RunnerTests(unittest.TestCase):
    def setUp(self):
        # proof_generator has no application-service dependencies beyond Finding.
        import proof_generator
        self.proof = proof_generator
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.which = patch.object(self.proof.shutil, 'which', return_value='/usr/bin/docker').start()
        self.addCleanup(patch.stopall)
        self.proc = Mock(returncode=0)
        self.proc.communicate.return_value = (b'\xff' + b'x' * 10000, b'\x00' + b'e' * 9000)
        self.popen = patch.object(self.proof.subprocess, 'Popen', return_value=self.proc).start()

    def run_command(self, **kw):
        return self.proof.run_w1_command(self.tmp.name, IMAGE, ('tool', 'argument'), stage='test', **kw)

    def test_offline_pinned_local_no_defaults_or_truncation(self):
        result = self.run_command()
        command = self.popen.call_args.args[0]
        self.assertEqual(result.stdout, self.proc.communicate.return_value[0])
        self.assertEqual(result.stderr, self.proc.communicate.return_value[1])
        self.assertEqual(result.runtime_argv, command)
        for token in ('--pull', 'never', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
                      '--security-opt', 'no-new-privileges', '--entrypoint', IMAGE):
            self.assertIn(token, command)
        self.assertIn('unix:///var/run/docker.sock', command)
        self.assertNotIn('--rm', command)
        self.assertNotIn('timeout', self.popen.call_args.kwargs)
        self.assertNotIn('text', self.popen.call_args.kwargs)
        self.proc.communicate.assert_called_once_with()

    def test_missing_docker_context_no_host_fallback(self):
        self.which.return_value = None
        self.assertTrue(self.run_command().unavailable_context)
        self.popen.assert_not_called()

    def test_missing_image_or_executable_context(self):
        for code in (125, 126, 127):
            self.proc.returncode = code
            self.assertTrue(self.run_command().unavailable_context)

    def test_signals_mark_interrupted_even_with_output(self):
        for code in (-9, -15, 137, 143):
            self.proc.returncode = code
            self.assertTrue(self.run_command().interrupted)

    def test_external_interruption_captures_partial_bytes_and_keeps_container(self):
        self.proc.returncode = 137
        self.proc.communicate.side_effect = [KeyboardInterrupt(), (b'full partial stdout', b'full partial stderr')]
        with patch.object(self.proof.subprocess, 'run', return_value=Mock(returncode=0, stdout=b'', stderr=b'')) as stop:
            result = self.run_command()
        self.assertTrue(result.interrupted)
        self.assertEqual(result.stdout, b'full partial stdout')
        self.assertIn(b'full partial stderr', result.stderr)
        self.assertIn('kill', stop.call_args.args[0])
        self.assertNotIn('rm', stop.call_args.args[0])

    def test_invalid_image_never_pulled(self):
        result = self.proof.run_w1_command(self.tmp.name, 'latest', ('tool',), stage='build')
        self.assertTrue(result.unavailable_context)
        self.popen.assert_not_called()

    def test_runtime_launch_failure_is_context_blockage(self):
        self.popen.side_effect = OSError('socket unavailable')
        self.assertTrue(self.run_command().unavailable_context)


if __name__ == '__main__':
    unittest.main()
