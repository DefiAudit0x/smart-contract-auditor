# F1–F5 fixes reapplied to current main

Fresh detached staging checkout: `/tmp/opencode/lbs-f1-f5-current-main-20261213`.
Base: `9cbad2f`, fetched from `origin/main`, including endpoint PR #82.

Reapplied F1 unconditional authorized local stop, F2 exact atomic recovery
publication, F4 shared stop barrier and rechecks (including consumption,
receiver and local handoff), F5 authenticated current-head fetch and verification,
A2 stage-boundary mapping, and 20 PartB regressions. The PR #82 endpoint
configuration remains in place. The deny-by-default instance receiver now accepts
barrier binding while continuing to refuse all intake.

Targeted command:

```sh
python3 -m unittest tests.test_lbs_fix_partb tests.test_lbs_stage3b tests.test_lbs_stage3c tests.test_lbs_stage3d tests.test_lbs_stage3e tests.test_lbs_configured_endpoint tests.test_lbs_instance -q
```

Final result: **227 passed, zero failures, zero errors, zero skips**, in
344.306 seconds. Output:
`/tmp/opencode/lbs-current-main-targeted-tests.log`.
Diff whitespace checks and Python compilation passed.

The targeted run contains 227 distinct tests: PartB 20; Stage 3B 51;
Stage 3C 34; Stage 3D 53; Stage 3E 56; configured endpoint 7; instance 6.

Changed files: this report; `tests/test_lbs_fix_partb.py`;
`tests/test_lbs_stage3d.py`; `tests/test_lbs_stage3e.py`;
`w1/lbs/anchor_process.py`; `w1/lbs/anchor_remote.py`; `w1/lbs/anchors.py`;
`w1/lbs/boundary.py`; `w1/lbs/gates.py`; `w1/lbs/instance.py`;
`w1/lbs/receiver.py`; `w1/lbs/recovery.py`; `w1/lbs/service.py`;
`w1/lbs/stage_consent.py`.

Tracked changes: 12 files, 140 insertions, 32 deletions. Two new files
(this report and the 198-line PartB suite) are additional to `git diff --stat`.

No commit, push, installed LBS restart, or operational secret access. Tests use
synthetic keys and temporary instances. The local stop remains sticky; external
provider cancellation and multi-process serialization are outside this change.
