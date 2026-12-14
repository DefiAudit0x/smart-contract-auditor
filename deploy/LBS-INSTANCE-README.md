# LBS persistent local instance — install and evidence

Date: 2026-12-13. Status: **deny-by-default local instance only.**
No owner consent, admission, qualification or operational acceptance is
provisioned or claimed. **Q6 remains GATE FAIL** until real authority
provisioning and independent review. G1–G9 and K13 remain open.

## What this is

A genuinely running, persistent, loopback-only `LocalService` process
under systemd, with durable main + anchor stores, real component-byte
readback, endpoint probes pinned to the Ollama serving process, and
restart continuity. Every authority port denies (owner, disclosures,
outcomes, verifier, receiver, tickets, envelopes, live, reconciliation),
so no consent grant, admission or gate permit can be issued. Grants
authorize only the instance's own ledger record types
(`ProcessingEvent`, `IDAllocation`) for its own namespace.

The root seed is generated at provisioning only to issue the single
role-key event and is **not persisted**. The same-host anchor store and
the protected bundle are **not independent storage**.

## Optional in-service B2 anchor

The instance factory reads `LBS_B2_CREDENTIALS_PATH`. Unset selects local-only
mode with a startup warning. Any supplied value enables mandatory B2 anchoring
in `defiaudit-lbs-anchors`. An empty or relative path fails startup. The same
setting is available as `b2_credentials_path` on `assemble_instance` and
`LocalService`. Use a regular, non-symlink file owned by the service user,
exactly 0600, in a private directory outside the checkout. The existing
`B2Config` loader checks it on startup and before each remote append.

The factory holds an exclusive directory lock. Run only one writer for the
namespace across all hosts, including maintenance tools. The synchronous
HTTP server keeps SQLite on its assembly thread. The shared EventLog lock
covers local commit, local anchor verification, B2 record then head and
readback, publication and gate issuance. This includes allocation records.
Remote scans read the chain synchronously, so allow for latency as it grows.

A B2 failure logs a fixed error, blocks further writes and makes health and
gate operations that reach the ledger return 503. Restart to retry. Startup
validates the local ledger and local anchor before any B2 writes, then checks
the entire namespace before adding a missing suffix in order. This handles
an empty namespace, a trailing record without its head, and lost acknowledgments.
Identical objects are skipped. Gaps, conflicts and unexpected objects block
startup. Each successful startup subsequently appends its usual fresh runtime
boundary. Recovery never publishes or issues a stranded permit. A crash between
SQLite commit and local anchor verification can still require owner reconciliation.
The remote catch-up path cannot clear a local uncertainty incident.

For an existing installation, stop the writer before switching the pinned
code directory and adding the path to the service environment. Keep the
existing instance directory and Ollama pins. Reload systemd and start LBS.
Verify loopback health, expected component digest and exact B2 head against
the local ledger. Health reports latched failures and does no periodic B2
probe. For rollback stop LBS, restore prior code and environment, reload and
preserve both stores and remote versions. Keep granting traffic disabled if
the restored version lacks mandatory anchoring.

## Install (server)

```bash
# 1. Code at the pinned commit (main after PR #80: e56c6cf, plus this slice)
git clone https://github.com/DefiAudit0x/smart-contract-auditor.git ~/smart-contract-auditor
cd ~/smart-contract-auditor && git checkout <instance-slice-commit>

# 2. Provision (refuses to overwrite; prints public facts only)
OLLAMA_PID=$(pgrep -f 'ollama serve' | head -1)
python3 -m w1.lbs.provision_instance --dir /home/ubuntu/lbs-instance \
    --port 18080 --ollama-pid "$OLLAMA_PID" --acknowledge-local-instance

# 3. systemd unit
sed -e 's#__REPO__#/home/ubuntu/smart-contract-auditor#' \
    -e 's#__INSTANCE_DIR__#/home/ubuntu/lbs-instance#' \
    deploy/lbs-instance.service | sudo tee /etc/systemd/system/lbs-instance.service
sudo systemctl daemon-reload
sudo systemctl enable --now lbs-instance
```

## Evidence commands

```bash
systemctl is-active lbs-instance          # active
systemctl is-enabled lbs-instance         # enabled
ss -ltnp | grep 18080                     # 127.0.0.1:18080 only
curl -s http://127.0.0.1:18080/health     # {"boundary_commitment_ref":...,"spec_digest":...}
for g in upload dispatch preparation invocation acceptance release; do
  curl -s -o /dev/null -w "$g %{http_code}\n" -X POST \
    -H 'Content-Type: application/json' -d '{}' \
    http://127.0.0.1:18080/lbs/gates/$g   # 403 for all six
done
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/   # 404

# Restart continuity: spec_digest identical before/after
curl -s http://127.0.0.1:18080/health
sudo systemctl restart lbs-instance
sleep 2
curl -s http://127.0.0.1:18080/health
ls -la /home/ubuntu/lbs-instance /home/ubuntu/lbs-instance/anchor
# bundle.json/role.key/main.sqlite 0600, dirs 0700
```

## Owner decisions remaining (before any granting instance)

1. **Root custody** — accept the non-persisted local root (rotation =
   reprovision), or provision an owner-held root and re-issue role keys.
2. **Consent actor + admission/qualification authority** — who may grant
   stage consent and admission; until then every port denies.
3. **B2 deployment** — enable the additional anchor and verify independent
   storage, retention and access controls.

Recommendation: keep this deny-by-default instance running as the
installed-path/restart evidence base, and decide (1) root custody next;
do not enable any granting port before that decision.
