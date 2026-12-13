"""Explicit provisioning for the deny-by-default LBS local instance.

Creates a protected bundle + role key on the machine where it runs and
initializes the anchor store. The root seed is generated only to issue
the single role-key event and is NOT persisted: root custody, rotation
and revocation are owner decisions requiring reprovisioning. No owner
consent, admission, qualification or operational acceptance is created;
Q6 remains GATE FAIL. Secret values are never printed.

Usage:
  python3 -m w1.lbs.provision_instance --dir /home/ubuntu/lbs-instance \
      --port 18080 --ollama-pid <pid> --acknowledge-local-instance
  Add --ollama-port 11435 to pin an alternate port on 127.0.0.1.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import time

from . import canonical as c, ed25519 as ed, rolekeys as rk
from .anchor_process import AnchorProcess
from .instance import POLICY_DIGEST, PROFILE, BUNDLE_VERSION, assemble_instance
from .probes import namespace_identity, process_identity
from .service import ServiceConfig
from .endpoint import DEFAULT_OLLAMA_PORT, destination

ROLE = 'admission'
ROLE_KEY_ID = 'local-instance-role'
STAGES = ('audit', 'validation')
PLACEHOLDER = b'// lbs-local-instance placeholder; no source admitted\n'
LIMITATIONS = (
    'Local instance only. No qualification, no operational acceptance, '
    'no admission, no owner consent; deny-by-default enforcement only. '
    'Q6 GATE FAIL stands.'
)


class _LocalSigner:
    """Signs the labelled local-instance records with the instance role key."""

    def __init__(self, seed):
        self.seed = seed

    def sign(self, ctx, message):
        return ed.sign(self.seed, message)

    def verify(self, ctx, message, signature):
        ed.verify(ed.public_key(self.seed), message, signature)


def _write_protected(path, data):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def provision(instance_dir, *, port, ollama_pid, ollama_port=DEFAULT_OLLAMA_PORT, now=None):
    """Provision a new local instance; refuse to overwrite anything."""
    root = Path(instance_dir).resolve()
    if root.exists():
        raise ValueError('instance directory already exists; refusing to overwrite')
    if type(port) is not int or not 0 <= port < 65536:
        raise ValueError('invalid listener port')
    now = int(time.time()) if now is None else now
    process_pin = process_identity(ollama_pid)
    namespace_pin = namespace_identity(ollama_pid)
    listener = 'tcp:' + destination(ollama_port)

    root_seed = secrets.token_bytes(32)
    role_seed = secrets.token_bytes(32)
    try:
        root_public = ed.public_key(root_seed)
        fingerprint = ed.root_fingerprint(root_public)
        namespace = 'lbs:{}:{}:local-instance'.format(fingerprint, ROLE)
        authority_ref = c.SealRef(
            record_type='AuthorityGrant', issuer_namespace=namespace,
            digest=hashlib.sha256(
                b'lbs-local-instance authority placeholder:' + namespace.encode()
            ).hexdigest())
        context = c.SigningContext(issuer_namespace=namespace,
                                   role_key_id=ROLE_KEY_ID,
                                   authority_ref=authority_ref,
                                   policy_digest=POLICY_DIGEST)
        valid_until = now + 10 * 365 * 24 * 3600
        role_event = rk.issue_role(
            rk.RoleKeyEvent(role=ROLE, role_key_id=ROLE_KEY_ID,
                            public_key_ed25519=ed.public_key(role_seed).hex(),
                            valid_from=now, valid_until=valid_until,
                            overlap_until=valid_until, action='activate',
                            prior_role_event_ref=None, reason_ref=None),
            rk.RootContext(issuer_namespace=namespace,
                           role_key_id='local-instance-root',
                           authority_ref=None, policy_digest=POLICY_DIGEST),
            root_seed,
            event=dict(event_id=c.IDRef(record_type='RoleKeyEventID',
                                        issuer_namespace=namespace,
                                        value='rolekeyeventid:1'),
                       occurred_at=now, sequence=1, previous_head_ref=None))

        signer = _LocalSigner(role_seed)
        artifact = c.DeclaredArtifact(
            artifact_id='LocalInstance.sol', size_bytes=len(PLACEHOLDER),
            encoding=c.ENCODING, source_fingerprint=c.source_fingerprint(PLACEHOLDER))
        region = c.Region(artifact_id='LocalInstance.sol', start=0, end=len(PLACEHOLDER))
        duty = context.issue(c.DutyTerms(
            duty_id='lbs-local-instance-duty',
            instructions='Local instance only; no work is admitted or performed.',
            completion_criteria=('deny-by-default enforcement evidence only',),
            context_policy='no context admitted'), signer)
        plans = tuple(c.StagePlan(
            stage_id=stage, duty_ref=duty.ref,
            obligations=(c.Obligation(obligation_ref=duty.ref, kind='source',
                                      region=region, producing_stage=None),)
            + (() if stage == STAGES[0] else
               (c.Obligation(obligation_ref=duty.ref, kind='upstream', region=None,
                             producing_stage=STAGES[0]),)))
            for stage in STAGES)
        terms = context.issue(c.PreworkTerms(
            terms_id='lbs-local-instance-terms', service=PROFILE,
            variant='single-sol', limitations=LIMITATIONS,
            requested_scope=(region,), requested_plans=plans,
            scope_election_text='No scope election is granted by this local instance.',
            profile_election_text='Profile lbs-local-instance; no assurance profile is granted.'),
            signer)
        scope = context.issue(c.Scope(
            inventory=(artifact,), original_scope=(region,), admitted_scope=(region,),
            exclusions=(), exclusion_reason_refs=(), plans=plans, declared_at=now,
            prework_ref=terms.ref), signer)
        run_payload = c.Run(
            run_id=c.IDRef(record_type='RunID', issuer_namespace=namespace, value='runid:1'),
            registration_authority=namespace,
            registration_id_ref=c.IDRef(record_type='RegistrationID',
                                        issuer_namespace=namespace,
                                        value='registrationid:1'),
            source_commitment=c.SealRef(
                record_type='SourceCommitment', issuer_namespace=namespace,
                digest=hashlib.sha256(
                    b'lbs-local-instance source commitment:' + namespace.encode()
                ).hexdigest()),
            scope_ref=scope.ref, stage_roster=STAGES,
            seal_nonce=hashlib.sha256(
                b'lbs-local-instance seal nonce:' + namespace.encode()).hexdigest())
        # Same envelope construction the ledger uses; real Ed25519 signature
        # by the instance role key over a clearly labelled local record.
        run_core = rk._core(run_payload, context, None, False)
        run = rk._envelope(run_core, ed.sign(role_seed, c.signature_input(run_core)))

        base = c.SealRef(
            record_type='LedgerEvent', issuer_namespace=namespace,
            digest=hashlib.sha256(
                b'lbs-local-instance ledger base:' + namespace.encode()).hexdigest())
        config = ServiceConfig(stages=STAGES, source_limit=262144,
                               report_limit=262144, request_limit=1048576,
                               listener=listener, process=process_pin,
                               namespace=namespace_pin, host='127.0.0.1', port=port,
                               ollama_port=ollama_port)
        bundle = dict(
            version=BUNDLE_VERSION, profile=PROFILE,
            service=c.primitive(config), context=c.primitive(context),
            root_public_key=root_public.hex(), root_fingerprint=fingerprint,
            policy_digest=POLICY_DIGEST,
            role_history=[role_event.envelope], run=run.envelope,
            scope=scope.envelope, terms=terms.envelope,
            initial_heads={namespace: c.primitive(base)},
            ollama=dict(pid=ollama_pid, port=ollama_port, process_pin=process_pin,
                        namespace_pin=namespace_pin))

        root.mkdir(mode=0o700, parents=True)
        os.chmod(root, 0o700)
        _write_protected(root / 'role.key', role_seed)
        _write_protected(root / 'bundle.json', c.canonical_json(bundle))
        anchor = AnchorProcess(root / 'anchor', initial_heads={namespace: base},
                               initialize=True)
        anchor.close()
    finally:
        del root_seed, role_seed

    # Prove the provisioned instance assembles end to end before reporting.
    with assemble_instance(root) as instance:
        identity = instance.service.identity()
    return dict(instance_dir=str(root), port=port, ollama_port=ollama_port, namespace=namespace,
                root_fingerprint=fingerprint, profile=PROFILE,
                spec_digest=identity['spec_digest'],
                boundary_commitment_ref=identity['boundary_commitment_ref'],
                root_seed_persisted=False,
                note='local instance only; deny-by-default; Q6 GATE FAIL stands')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dir', required=True)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--ollama-pid', type=int, required=True)
    parser.add_argument('--ollama-port', type=int, default=DEFAULT_OLLAMA_PORT,
                        help='exact loopback Ollama port (default: 11434)')
    parser.add_argument('--acknowledge-local-instance', action='store_true',
                        help='acknowledge this is a deny-by-default local '
                             'instance, not qualification or acceptance')
    args = parser.parse_args()
    if not args.acknowledge_local_instance:
        parser.error('--acknowledge-local-instance is required')
    print(json.dumps(provision(args.dir, port=args.port,
                               ollama_pid=args.ollama_pid, ollama_port=args.ollama_port),
                     indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
