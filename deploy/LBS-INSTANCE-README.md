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
the protected bundle are **not independent storage**. The B2 remote
anchor (`defiaudit-lbs-anchors`, least-privilege key `lbs-anchor-lp`)
is not yet wired into this instance.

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
3. **B2 remote anchor wiring** — bind `anchor_remote` (content-addressed,
   PR #80) as the independent anchor instead of the same-host store.

Recommendation: keep this deny-by-default instance running as the
installed-path/restart evidence base, and decide (1) root custody next;
do not enable any granting port before that decision.
