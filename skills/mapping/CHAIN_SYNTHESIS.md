# Mapping — Cross-Endpoint Chain Synthesis (M9)

Moved from `SKILL.md` to keep the main workflow under the skill-lint size limit. Run this once after M1-M8.

## Phase M9: Cross-Endpoint Chain Synthesis (ENGAGEMENT-LEVEL — runs ONCE after all M1-M8 complete)

**This phase is different.** M1-M8 are per-endpoint and run for every endpoint independently. M9 runs **once per engagement**, by the Lead, after every dispatched endpoint has a profile file. It synthesizes chains across the entire profile set.

### When M9 runs

- All M1-M8 worker dispatches have completed
- Every endpoint in `engagement/spider/auth/sitemap.json` has a corresponding `engagement/mapping/EP-XXX.profile.yaml`
- No `mapping_status: in_progress` profiles remain
- BEFORE any Phase 3 (Testing) dispatch

If Phase 3 testing has already started for some high-confidence single-endpoint hypotheses, that's fine — M9 runs in parallel and produces additional chain hypotheses that Phase 3 picks up next.

### How M9 runs

The Lead (not a Worker) loads `skills/chaining/SKILL.md` and follows its 5-phase workflow:

1. **Gadget Inventory** — scan every EP-XXX.profile.yaml for gadgets matching the catalog in `skills/chaining/SKILL.md` Phase 1. Write `engagement/mapping/CHAIN-INVENTORY.md`.
2. **Forward Synthesis** — for each gadget, walk `skills/chaining/forward_patterns.md` to find amplifiers present in inventory. Produces candidate chains.
3. **Backward Synthesis** — for each Critical/High impact category the program pays for, walk `skills/chaining/backward_patterns.md` to identify required primitive sets. Search inventory for matches.
4. **Chain Construction** — write each viable chain as `engagement/mapping/CHAINS-NNN.hypothesis.md`. Apply priority scoring formula.
5. **Impact Modeling** — for each chain, write the business-impact statement using `skills/chaining/business_impact_mapping.md` templates. Done before any Phase 3 dispatch.

### M9 outputs

- `engagement/mapping/CHAIN-INVENTORY.md` — gadget catalog with G-XXX IDs referencing source EP-XXX profiles
- `engagement/mapping/CHAINS-NNN.hypothesis.md` — one file per chain hypothesis, with priority score and components
- (optional) `engagement/mapping/CHAIN-GAPS.md` — list of primitive gaps that, if probed, would unlock additional chains. Becomes new mapping tasks to dispatch back to Workers.

### M9 stop conditions

- All `impact_floor: critical|high` hypotheses (single-endpoint) plus all chain hypotheses scored above the priority threshold (typically 12 per the chaining skill formula) are documented
- Remaining inventory has been examined for chain-gap probes; gap-probe tasks dispatched if any high-value chains are one primitive away

### Smart-overlap rule still applies

Once M9 produces chain hypotheses, individual chains can be dispatched to Phase 3 immediately — no need to wait for all chains to be enumerated. The Lead picks the highest-priority chain, dispatches it, and continues M9 work in parallel.



### What You DO
- Send harmless probes (markers, structurally-meaningful inputs that don't access others' data)
- Baseline every endpoint with auth and unauth variants
- Classify every parameter
- Detect signals and generate hypotheses
- Capture passive findings inline

### What You DON'T Do
- Don't change identifier VALUES (no `id=100` → `id=101` testing — that's Testing's job)
- Don't bruteforce paths (no gobuster, no ffuf — Spider tool handles discovery)
- Don't run vulnerability scanners (no nikto, no nuclei, no sqlmap)
- Don't "explore other endpoints" — stick to your assigned endpoint(s)
- Don't exploit findings — generate hypotheses for Testing workers

### Scope Lock
You receive ONE endpoint (or small group). You map that endpoint completely. If you discover signals for OTHER endpoints, note them in `cross_endpoint_signals` and let the Lead decide. Do NOT go map other endpoints on your own initiative.

### Stop Conditions
- Application returns 5+ consecutive 5xx errors → STOP, mark as `operational_halt`
- Session expires mid-mapping → STOP, request fresh session from Lead
- WAF blocks all probes → mark as `waf_blocked`, complete the profile with what you have, suggest WAF bypass testing

---
