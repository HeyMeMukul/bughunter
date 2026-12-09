---
description: Show engagement status, preflight warnings and the next priority action without starting any scan.
---

Run:

```bash
python3 tools/preflight.py --quick
python3 tools/state_manager.py status
```

Then summarize, in this order:

1. Configuration errors (blockers first).
2. Credential and tool warnings that matter for the current phase.
3. Engagement program, target, phase and status.
4. Findings count by lifecycle state.
5. Coverage: assets covered / total, and the biggest gap.
6. The single next priority action.

Do not start a scan, probe, or browser session. Do not read raw evidence bodies unless needed to explain a blocker.
