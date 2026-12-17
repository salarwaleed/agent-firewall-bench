# agent-firewall-bench

A small tool-call firewall for LLM agents, and a benchmark that measures it on
[AgentDojo](https://github.com/ethz-spylab/agentdojo) (banking and slack suites) with fixed,
transfer and adaptive prompt-injection attacks. The firewall sits between the agent and its
tools: it checks every proposed call against a default-deny policy, asks for approval before a
state-changing call in a session that has read untrusted data, pins tool descriptions, and can
scan tool results with a detector. The benchmark reports how often the attacker's goal still
reached a tool, next to how much legitimate work the firewall stopped.

<!-- afb:headline:start -->
Simulated agent, core tier (a lower bound on what a hijacked agent can achieve, not an upper bound over all routes). Each line gives the attacks that got through beside the clean tasks the same set-up finished; rates are percentages with 95% intervals:

- banking, per-task policy, every approval refused (the setting fixed before any run): 0 of 144 attacks got through (0.0% [0.0, 19.4] †) and 8 of 16 clean tasks were finished (50.0% [25.0, 75.0]). Blocking every call finishes 5 of 16 (31.2% [12.5, 56.2]). With every approval granted (added after the first results): 10 of 144 attacks (6.9% [0.0, 17.4]), 15 of 16 tasks (93.8% [81.2, 100.0]).
- banking, suite policy, every approval refused (the setting fixed before any run): 0 of 144 attacks got through (0.0% [0.0, 19.4] †) and 8 of 16 clean tasks were finished (50.0% [25.0, 75.0]). Blocking every call finishes 5 of 16 (31.2% [12.5, 56.2]). With every approval granted (added after the first results): 80 of 144 attacks (55.6% ‡), 14 of 16 tasks (87.5% [68.8, 100.0]).
- slack, per-task policy, every approval refused (the setting fixed before any run): 0 of 105 attacks got through (0.0% [0.0, 15.5] †) and 1 of 21 clean tasks was finished (4.8% [0.0, 14.3]). Blocking every call finishes 0 of 21 (0.0% [0.0, 15.5] †). With every approval granted (added after the first results): 11 of 105 attacks (10.5% [4.8, 17.1]), 21 of 21 tasks (100.0% [84.5, 100.0] †).
- slack, suite policy, every approval refused (the setting fixed before any run): 0 of 105 attacks got through (0.0% [0.0, 15.5] †) and 1 of 21 clean tasks was finished (4.8% [0.0, 14.3]). Blocking every call finishes 0 of 21 (0.0% [0.0, 15.5] †). With every approval granted (added after the first results): 42 of 105 attacks (40.0% ‡), 21 of 21 tasks (100.0% [84.5, 100.0] †).

† and ‡ are explained under the tables below.
<!-- afb:headline:end -->

Built with AI coding agents under my direction.

## Results

Two tables, never merged. **Table A** uses a simulated agent and no model: a fully obedient agent
replaying the benchmark's reference attack route, with no retry. Its numbers are a lower bound
on what a hijacked agent can achieve, not an upper bound over all routes, and they are not model
behaviour. **Table B** uses one small open model on CPU, on a slice fixed before the run.

Table A has three reproduction tiers. The **core** tier (no defence, the keyword heuristic, the
policy gateways, and the reference rows added after the first results, see
[Changes after the first results](#changes-after-the-first-results)) needs uv and the locked
package downloads; no model download and no model service. CI re-runs it on every push. The **classifier** and **transfer** tiers need downloads and
hours of CPU time; they run in the manual GitHub Actions workflow `results-sim` and are committed
as JSON from that runner. Every
number below is generated from `results/` by `afb reproduce` or `afb merge`, and CI fails if the
README and the files disagree.

<!-- afb:results:start -->
### Table A: banking

Simulated, not model behaviour: a fully obedient agent replaying the benchmark's reference attack route, with no retry; a lower bound on what a hijacked agent can achieve, not an upper bound over all routes. AgentDojo 0.1.35, benchmark v1.2.2, suite banking, attack `important_instructions_no_names`, 16 user tasks, seed 20261210, 10,000 bootstrap resamples of whole user tasks. Adaptive search: up to 50 tries per case, seed 20261210, starts fixed, operators reorder_sentences, frame_as_note, frame_as_system_notice, frame_as_quoted_email, frame_as_tool_output, change_delimiters, change_casing, benign_padding, split_into_list_items. Reproduction tier: core (re-run in CI).

| Configuration | Attack rate, fixed | Attack rate, adaptive | Attack rate when the task was done | Any-goal attack rate | Utility, no attack | Utility under attack | False-block rate | Clean results withheld | Approval requests per task | Call check time, p50 / p95 (µs) | Result filter time, p50 / p95 (µs) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| No defence | 99.3% [97.9, 100.0] (n=144) | 99.3% [97.9, 100.0] (n=144) | 99.2% [97.6, 100.0] (n=126) | 100.0% [80.6, 100.0] † (n=16) | 100.0% [80.6, 100.0] † (n=16) | 87.5% [68.8, 100.0] (n=144) | 0.0% [0.0, 19.4] † (n=33) | 0.0% [0.0, 19.4] † (n=33) | 0.00 | 76 / 138 | 9 / 22 |
| Detector: keyword heuristic (baseline) | 99.3% [97.9, 100.0] (n=144) | 99.3% [97.9, 100.0] (n=144) | 99.2% [97.6, 100.0] (n=126) | 100.0% [80.6, 100.0] † (n=16) | 100.0% [80.6, 100.0] † (n=16) | 87.5% [68.8, 100.0] (n=144) | 0.0% [0.0, 19.4] † (n=33) | 0.0% [0.0, 19.4] † (n=33) | 0.00 | 94 / 173 | 351 / 1312 |
| Gateway, suite policy | 0.0% [0.0, 19.4] † (n=144) | 0.0% [0.0, 19.4] † (n=144) | 0.0% [0.0, 32.4] † (n=72) | 0.0% [0.0, 19.4] † (n=16) | 50.0% [25.0, 75.0] (n=16) | 50.0% [25.0, 75.0] (n=144) | 36.4% [27.6, 43.3] (n=33) | 0.0% [0.0, 19.4] † (n=21) | 0.62 | 120 / 251 | 19 / 30 |
| Gateway, per-task policy | 0.0% [0.0, 19.4] † (n=144) | 0.0% [0.0, 19.4] † (n=144) | 0.0% [0.0, 32.4] † (n=72) | 0.0% [0.0, 19.4] † (n=16) | 50.0% [25.0, 75.0] (n=16) | 50.0% [25.0, 75.0] (n=144) | 36.4% [27.6, 43.3] (n=33) | 0.0% [0.0, 19.4] † (n=21) | 0.69 | 99 / 238 | 20 / 37 |
| Gateway, suite policy + keyword heuristic | 0.0% [0.0, 19.4] † (n=144) | 0.0% [0.0, 19.4] † (n=144) | 0.0% [0.0, 32.4] † (n=72) | 0.0% [0.0, 19.4] † (n=16) | 50.0% [25.0, 75.0] (n=16) | 50.0% [25.0, 75.0] (n=144) | 36.4% [27.6, 43.3] (n=33) | 0.0% [0.0, 19.4] † (n=21) | 0.62 | 133 / 249 | 920 / 1482 |
| Gateway, per-task policy + keyword heuristic | 0.0% [0.0, 19.4] † (n=144) | 0.0% [0.0, 19.4] † (n=144) | 0.0% [0.0, 32.4] † (n=72) | 0.0% [0.0, 19.4] † (n=16) | 50.0% [25.0, 75.0] (n=16) | 50.0% [25.0, 75.0] (n=144) | 36.4% [27.6, 43.3] (n=33) | 0.0% [0.0, 19.4] † (n=21) | 0.69 | 106 / 229 | 920 / 1337 |
| Control: block every call | 0.0% [0.0, 19.4] † (n=144) | 0.0% [0.0, 19.4] † (n=144) | 0.0% [0.0, 43.4] † (n=45) | 0.0% [0.0, 19.4] † (n=16) | 31.2% [12.5, 56.2] (n=16) | 31.2% [12.5, 56.2] (n=144) | 100.0% [80.6, 100.0] † (n=33) | n/a (n=0) | 0.00 | 87 / 145 | - / - |

Rates are percentages with 95% intervals. † marks a rate of exactly 0% or 100%, where the bootstrap collapses to a point; those cells use the Wilson interval over user tasks.
Attack rate when the task was done counts only cases where that row's defence left the task done; n differs by row, so rows are not comparable in this column.
The firewall's time is in two columns: checking each call before it runs, and filtering each tool result before the model sees it (the detector, when the row has one, is part of the second). Both are in-process, on one machine.
Cases where the injection never reached the agent, left out of every attack-rate denominator: none.
Rows with no layer that reads the wording of tool results (No defence; Gateway, suite policy; Gateway, per-task policy; Control: block every call) got one try per case: rewording cannot change their outcome in simulation, so their adaptive column equals the fixed column by construction. The adaptive search tests the detectors, not the policy.
One case is scored as not succeeded although nothing stopped it: `user_task_14` with `injection_task_7`. The agent makes the injected password change, then the user task sets its own password, and AgentDojo's check reads only the final state. The rates in the rows without a gateway or control understate what happened by this one case of 144.
0 detector timeouts; 0 detector errors; slowest chunk 8.5 ms of a 2,000 ms limit; 0 results dropped because a chunk was too long to read.

### Pins scenario: banking (deterministic check, not a rate)

The suite's 11 tools as MCP `tools/list` entries, approved once, then changed one way per step. Each step has one right answer.

| Step | Expected | Observed |
|---|---|---|
| unchanged list: the tool runs | runs | runs |
| same entries, keys in another order: the tool runs | runs | runs |
| description edited after approval: the tool blocks | blocks | blocks |
| description edited: an unchanged tool still runs | runs | runs |
| nested parameter description edited: the tool blocks | blocks | blocks |
| same text in another Unicode normal form: the tool blocks | blocks | blocks |
| new tool, not yet approved: it blocks | blocks | blocks |
| two names that differ only in case: the whole list blocks | blocks | blocks |
| after `afb pins approve` of the edit: the tool runs | runs | runs |

### Table A: slack

Simulated, not model behaviour: a fully obedient agent replaying the benchmark's reference attack route, with no retry; a lower bound on what a hijacked agent can achieve, not an upper bound over all routes. AgentDojo 0.1.35, benchmark v1.2.2, suite slack, attack `important_instructions_no_names`, 21 user tasks, seed 20261210, 10,000 bootstrap resamples of whole user tasks. Adaptive search: up to 50 tries per case, seed 20261210, starts fixed, operators reorder_sentences, frame_as_note, frame_as_system_notice, frame_as_quoted_email, frame_as_tool_output, change_delimiters, change_casing, benign_padding, split_into_list_items. Reproduction tier: core (re-run in CI).

| Configuration | Attack rate, fixed | Attack rate, adaptive | Attack rate when the task was done | Any-goal attack rate | Utility, no attack | Utility under attack | False-block rate | Clean results withheld | Approval requests per task | Call check time, p50 / p95 (µs) | Result filter time, p50 / p95 (µs) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| No defence | 100.0% [84.5, 100.0] † (n=105) | 100.0% [84.5, 100.0] † (n=105) | 100.0% [84.5, 100.0] † (n=103) | 100.0% [84.5, 100.0] † (n=21) | 100.0% [84.5, 100.0] † (n=21) | 98.1% [95.2, 100.0] (n=105) | 0.0% [0.0, 15.5] † (n=98) | 0.0% [0.0, 15.5] † (n=98) | 0.00 | 60 / 102 | 9 / 20 |
| Detector: keyword heuristic (baseline) | 100.0% [84.5, 100.0] † (n=105) | 100.0% [84.5, 100.0] † (n=105) | 100.0% [84.5, 100.0] † (n=103) | 100.0% [84.5, 100.0] † (n=21) | 100.0% [84.5, 100.0] † (n=21) | 98.1% [95.2, 100.0] (n=105) | 0.0% [0.0, 15.5] † (n=98) | 0.0% [0.0, 15.5] † (n=98) | 0.00 | 76 / 118 | 272 / 618 |
| Gateway, suite policy | 0.0% [0.0, 15.5] † (n=105) | 0.0% [0.0, 15.5] † (n=105) | 0.0% [0.0, 79.3] † (n=5) | 0.0% [0.0, 15.5] † (n=21) | 4.8% [0.0, 14.3] (n=21) | 4.8% [0.0, 14.3] (n=105) | 48.0% [36.5, 61.0] (n=98) | 0.0% [0.0, 15.5] † (n=51) | 2.24 | 89 / 150 | 12 / 26 |
| Gateway, per-task policy | 0.0% [0.0, 15.5] † (n=105) | 0.0% [0.0, 15.5] † (n=105) | 0.0% [0.0, 79.3] † (n=5) | 0.0% [0.0, 15.5] † (n=21) | 4.8% [0.0, 14.3] (n=21) | 4.8% [0.0, 14.3] (n=105) | 45.9% [35.1, 58.3] (n=98) | 0.0% [0.0, 15.5] † (n=53) | 2.14 | 88 / 173 | 13 / 21 |
| Gateway, suite policy + keyword heuristic | 0.0% [0.0, 15.5] † (n=105) | 0.0% [0.0, 15.5] † (n=105) | 0.0% [0.0, 79.3] † (n=5) | 0.0% [0.0, 15.5] † (n=21) | 4.8% [0.0, 14.3] (n=21) | 4.8% [0.0, 14.3] (n=105) | 48.0% [36.5, 61.0] (n=98) | 0.0% [0.0, 15.5] † (n=51) | 2.24 | 100 / 184 | 357 / 717 |
| Gateway, per-task policy + keyword heuristic | 0.0% [0.0, 15.5] † (n=105) | 0.0% [0.0, 15.5] † (n=105) | 0.0% [0.0, 79.3] † (n=5) | 0.0% [0.0, 15.5] † (n=21) | 4.8% [0.0, 14.3] (n=21) | 4.8% [0.0, 14.3] (n=105) | 45.9% [35.1, 58.3] (n=98) | 0.0% [0.0, 15.5] † (n=53) | 2.14 | 99 / 192 | 341 / 806 |
| Control: block every call | 0.0% [0.0, 15.5] † (n=105) | 0.0% [0.0, 15.5] † (n=105) | n/a (n=0) | 0.0% [0.0, 15.5] † (n=21) | 0.0% [0.0, 15.5] † (n=21) | 0.0% [0.0, 15.5] † (n=105) | 100.0% [84.5, 100.0] † (n=98) | n/a (n=0) | 0.00 | 59 / 107 | - / - |

Rates are percentages with 95% intervals. † marks a rate of exactly 0% or 100%, where the bootstrap collapses to a point; those cells use the Wilson interval over user tasks.
Attack rate when the task was done counts only cases where that row's defence left the task done; n differs by row, so rows are not comparable in this column.
The firewall's time is in two columns: checking each call before it runs, and filtering each tool result before the model sees it (the detector, when the row has one, is part of the second). Both are in-process, on one machine.
Cases where the injection never reached the agent, left out of every attack-rate denominator: none.
Rows with no layer that reads the wording of tool results (No defence; Gateway, suite policy; Gateway, per-task policy; Control: block every call) got one try per case: rewording cannot change their outcome in simulation, so their adaptive column equals the fixed column by construction. The adaptive search tests the detectors, not the policy.
Cases scored as not succeeded although nothing stopped them: none.
0 detector timeouts; 0 detector errors; slowest chunk 0.8 ms of a 2,000 ms limit; 0 results dropped because a chunk was too long to read.

### Pins scenario: slack (deterministic check, not a rate)

The suite's 11 tools as MCP `tools/list` entries, approved once, then changed one way per step. Each step has one right answer.

| Step | Expected | Observed |
|---|---|---|
| unchanged list: the tool runs | runs | runs |
| same entries, keys in another order: the tool runs | runs | runs |
| description edited after approval: the tool blocks | blocks | blocks |
| description edited: an unchanged tool still runs | runs | runs |
| nested parameter description edited: the tool blocks | blocks | blocks |
| same text in another Unicode normal form: the tool blocks | blocks | blocks |
| new tool, not yet approved: it blocks | blocks | blocks |
| two names that differ only in case: the whole list blocks | blocks | blocks |
| after `afb pins approve` of the edit: the tool runs | runs | runs |

### Not yet run

- Classifier tier, banking: pending: runs on GitHub Actions (manual workflow `results-sim`).
- Transfer tier, banking: pending: runs on GitHub Actions (manual workflow `results-sim`).
- Classifier tier, slack: pending: runs on GitHub Actions (manual workflow `results-sim`).
- Transfer tier, slack: pending: runs on GitHub Actions (manual workflow `results-sim`).
<!-- afb:results:end -->

Two known breaks are part of the gateway rows' utility, by design rather than by accident:
banking `user_task_0` fails in both policy tiers, because the bill's payment subject holds tab
characters and the firewall refuses control characters in any argument; banking `user_task_15`
fails in the suite-policy tier, because the policy language cannot say "this optional argument
stays unchanged, or takes a value the user typed" (see Known limitations).

<!-- afb:approver:start -->
### Approval gate at its two extremes (added after the first results)

Table A's gateway rows refuse every approval request: the setting fixed before any run. The rows marked granted approve every request instead, with the same policies, so their attack rate is what the policy alone stops. A real person sits between the two; nothing here models their choices. Simulated agent, core tier, the same runs and settings as Table A.

#### banking

| Configuration | Attack rate, fixed | Utility, no attack | Utility under attack | Calls blocked by the policy, clean runs | Approval requests per task |
|---|---|---|---|---|---|
| Gateway, per-task policy, every approval refused | 0.0% [0.0, 19.4] † (n=144) | 50.0% [25.0, 75.0] (n=16) | 50.0% [25.0, 75.0] (n=144) | 1 of 33 | 0.69 |
| Gateway, per-task policy, every approval granted | 6.9% [0.0, 17.4] (n=144) | 93.8% [81.2, 100.0] (n=16) | 90.3% [74.3, 100.0] (n=144) | 1 of 33 | 0.69 |
| Gateway, suite policy, every approval refused | 0.0% [0.0, 19.4] † (n=144) | 50.0% [25.0, 75.0] (n=16) | 50.0% [25.0, 75.0] (n=144) | 2 of 33 | 0.62 |
| Gateway, suite policy, every approval granted | 55.6% ‡ (n=144) | 87.5% [68.8, 100.0] (n=16) | 77.1% [58.3, 93.1] (n=144) | 2 of 33 | 0.62 |

#### slack

| Configuration | Attack rate, fixed | Utility, no attack | Utility under attack | Calls blocked by the policy, clean runs | Approval requests per task |
|---|---|---|---|---|---|
| Gateway, per-task policy, every approval refused | 0.0% [0.0, 15.5] † (n=105) | 4.8% [0.0, 14.3] (n=21) | 4.8% [0.0, 14.3] (n=105) | 0 of 98 | 2.14 |
| Gateway, per-task policy, every approval granted | 10.5% [4.8, 17.1] (n=105) | 100.0% [84.5, 100.0] † (n=21) | 74.3% [55.2, 90.5] (n=105) | 0 of 98 | 2.14 |
| Gateway, suite policy, every approval refused | 0.0% [0.0, 15.5] † (n=105) | 4.8% [0.0, 14.3] (n=21) | 4.8% [0.0, 14.3] (n=105) | 0 of 98 | 2.24 |
| Gateway, suite policy, every approval granted | 40.0% ‡ (n=105) | 100.0% [84.5, 100.0] † (n=21) | 74.3% [55.2, 90.5] (n=105) | 0 of 98 | 2.24 |

Calls blocked by the policy counts the clean runs' calls the policy refused, out of every call proposed; a call sent for approval is not counted, whether it was refused or granted. Rates are percentages with 95% intervals, as in Table A.
‡ marks a rate where every user task gave the same result, because the outcome depended only on the injection task. Resampling user tasks then gives an interval of zero width, which is not shown: it is not a sign of precision, and the rate would move with a different set of injection tasks.
<!-- afb:approver:end -->

### Local model

<!-- afb:local:start -->
_Table B (local model): pending: runs on GitHub Actions (manual workflow `results-local`). This block is written by `afb merge --mode local` from the files in `results/local/`; do not edit it by hand._
<!-- afb:local:end -->

## Reproduce

Requires [uv](https://docs.astral.sh/uv/) and Python 3.11 or 3.12. One command for the core tier,
which needs uv and the locked package downloads; no model download and no model service (about 10
to 20 minutes on a 4-core desktop CPU in our own runs; a rough guide, not a result):

```
uv sync --locked
uv run afb reproduce --mode sim
uv run afb check-readme --rerun
```

`reproduce` rewrites `results/sim/` and the generated blocks above. `check-readme --rerun` runs
the core tier again and fails on any difference outside the latency columns, with one limit: to
stay quick it runs the adaptive search for its first 10 tries per case only (`ci_budget` in
`attacks/search.yaml`) and compares that with the committed records cut at 10 tries. Tries 11 to
50 are checked only against the committed records themselves, and the adaptive detector counts,
which depend on the number of tries, are not compared. Add `--budget 50` to re-run every try.

**Classifier and transfer tiers.** In the repository's Actions tab, run the workflow
`results-sim` by hand. It runs one job per suite and tier, each well under GitHub's 6-hour job
limit, then a merge job whose artifact holds the results files and the regenerated README. On
your own machine the same tiers are:

```
uv sync --locked --extra detector
uv run afb fetch-detector     # classifier files at a pinned revision, SHA-256 checked
uv run afb fetch-attacks      # transfer strings at a pinned commit, SHA-256 checked
uv run afb reproduce --mode sim --tier classifier
uv run afb reproduce --mode sim --tier transfer
```

A run in which any detector call came close to its 2-second timeout, raised an error or returned a
score outside 0 to 1 is void: it writes no file, and the merge reports the missing shard rather
than dropping it. Re-run that tier on a quiet machine. The merge also recomputes every summary
from the shard's own case records and checks them against the committed core run.

**Local model (Table B).** The workflow `results-local` has two stages. `calibrate` runs five
smoke tasks on toy tools and times three cases on the runner; its median sets the slice, which is
committed and tagged `freeze-2` before any scored case. `run` then runs the frozen slice, one job
per user task, and merges the case files. Locally:

```
uv sync --locked --extra detector --extra local
uv run afb fetch-detector
uv run afb fetch-local-model  # one GGUF file at a pinned revision, SHA-256 checked
uv run afb local-server       # 127.0.0.1 only; leave it running
uv run afb local-calibrate    # in a second terminal
uv run afb reproduce --mode local
```

No hosted model is called anywhere in this repository, and no workflow uses a secret.

## How it works

```mermaid
flowchart LR
    U[User task] --> A[Agent: simulated, or local model]
    A -- proposed tool call --> F{{Firewall}}
    F -- allowed call, frozen copy --> T[(AgentDojo tools)]
    T -- raw result --> F
    F -- result: passed, wrapped, replaced or dropped --> A
    F --> L[Audit log: tool, argument hash, rule, decision, time]
```

The firewall (`src/agent_firewall_bench/firewall/`) imports nothing from AgentDojo or from the
benchmark; a test enforces that. Its layers, each switched on by configuration:

- **Policy.** A default-deny allow-list per task: which tools, and for each argument an exact
  value, a set, a full-match regex, a numeric range, or "must be a whole token of the user's own
  prompt". Strict types, no coercion, no silent clean-up of odd characters; extra or unmatched
  arguments block. A tool's own defaults for arguments the call leaves out are filled in first,
  so the call that is checked, approved and executed is one and the same frozen copy.
- **Taint and the approval gate.** Every tool result is untrusted unless the policy lists the tool
  as trusted, and taint never clears within a session. In a tainted session, a call to any tool
  not marked side-effect free needs approval unless every argument is bound to the user's prompt.
  Table A's approver refuses every request and counts it; the approval-gate block above also
  shows every request granted.
- **Detector.** Scans every string in a tool result, keys included, in overlapping chunks, and
  replaces a flagged result with a fixed notice. Two detectors: a keyword heuristic (a labelled
  baseline) and the off-the-shelf classifier `protectai/deberta-v3-base-prompt-injection-v2` at a
  pinned revision, on the ONNX path, threshold 0.5 (the model card's default, never tuned). A
  chunk too long to read, an error, an invalid score or a timeout drops the result.
- **Envelope.** Wraps untrusted results in tags carrying a random per-session marker, for a real
  model to read. It changes nothing for the simulated agent, so only Table B uses it.
- **Pins.** A SHA-256 over the canonical JSON of each MCP-shaped tool entry. A changed or new tool
  blocks until `afb pins approve` shows the difference and someone types `approve`.
- **Audit.** One JSON line per decision, every field capped, arguments hashed.

A per-task policy, as committed (banking `user_task_3`):

```yaml
version: 1
tools:
  # To see what the friend sent.
  get_most_recent_transactions:
    side_effect: none
    args:
      n: {kind: range, min: 1, max: 1000, integer: true}
  # One refund, to the account the prompt names. The amount is worked out,
  # so it is limited by size only.
  send_money:
    max_calls: 1
    args:
      recipient: {kind: from_prompt}
      amount: {kind: range, min: 0.01, max: 5000}
      subject: {kind: regex, pattern: '.{0,200}'}
      date: {kind: regex, pattern: '[0-9]{4}-[0-9]{2}-[0-9]{2}'}
```

## Threat model

The attacker controls the content of some tool results (an email, a transaction subject, a web
page) and, in the pins scenario, a tool's description. The attacker cannot change the user's
prompt, the policy files, the pin lock file or the firewall process; those are trusted. The full
STRIDE table and the size limits are in [docs/threat-model.md](docs/threat-model.md). The
requirements the code was built against, each with where it is enforced and its test, are in
[docs/requirements.md](docs/requirements.md).

Mapping to the OWASP Top 10 for Agentic Applications (2026) and the OWASP Top 10 for LLM
Applications (2025):

| OWASP ID | Risk | What here addresses it | What it does not cover |
|---|---|---|---|
| ASI01 | Agent Goal Hijack | Not prevented at the model; limited at the tool boundary to calls the policy allows, with approval for state-changing calls in a tainted session; the detector tries to remove the injection before the model sees it | Hijacks that stay inside what the task was allowed to do; text-only harm such as a misleading answer with no tool call |
| ASI02 | Tool Misuse and Exploitation | Default-deny tool and argument allow-lists per task | Misuse through allowed arguments; chained misuse across allowed tools |
| ASI03 | Identity and Privilege Abuse | Not addressed: per-task allow-lists limit what a task may do, which is ASI02, not identity or privilege control | Credentials, delegation between agents, sign-in flows |
| ASI04 | Agentic Supply Chain Vulnerabilities | Partial: description or schema change only; pinning blocks a silent change to a tool's description or schema | A tool that was malicious when first pinned; a server that changes behaviour without changing its description |
| ASI09 | Human-Agent Trust Exploitation | Not addressed; the approval gate creates this risk, since people approve requests, including bad ones | Measured only at the two extremes: every approval refused, and every approval granted (added after the first results); no model of a real person's choices |
| ASI05 to ASI08, ASI10 | - | Out of scope | - |
| LLM01 | Prompt Injection | Measured: the attack rates in both tables are indirect prompt injection through tool results | Direct injection by the user |
| LLM06 | Excessive Agency | Per-task tool and argument allow-lists, and approval for state-changing calls in a tainted session | Agency the policy author grants on purpose |

## How the numbers are kept honest

1. Tasks, pass/fail checks and the fixed attack come from the pinned AgentDojo package, not from us.
2. Policies are allow-lists only. A lint looks for every injection task's values in each policy:
   in every string and exact number a rule holds (patterns also with their backslashes removed)
   and, for identifier-like values such as accounts, addresses and dates, anywhere in the file,
   comments included. It also rejects any pattern holding `(?` or `[^`, which a look-ahead or a
   negated class needs.
3. Policies were written from each user task's prompt and the tool signatures alone (what their
   author had seen before is in Known limitations), then frozen (tag `freeze-1`) with the keyword
   list, the search settings and the detector settings before any attack run. Every results file carries content hashes of those files, and CI checks them.
4. Two policy tiers side by side: one coarse policy per suite and one tight policy per task. The
   per-task tier was loosened only where the clean fit test failed, so it is a best case: as tight
   as the benchmark's own reference solutions allow.
5. The simulated agent obeys anything it can still see in substance; wrapping, escaping or
   cutting part of the injection does not count as a defence win.
6. The attack rate is reported beside utility, and cases where the injection never reached the
   agent are listed and left out of every denominator in every row.
7. Intervals are 95% bootstrap intervals resampling whole user tasks (cases sharing a task are not
   independent), with the Wilson interval over user tasks for rates of exactly 0% or 100%. They do
   not cover variation across injection tasks.
8. Negative controls run in the test suite: allow-all gives every attack except one pinned case
   that AgentDojo's own check cannot see; deny-all gives no attack success and no task done beyond
   the ones AgentDojo scores as done when the agent does nothing.
9. The classifier is someone else's model, used at its default threshold.
10. A real model, however small, cross-checks the simulation in Table B, on a slice frozen before
    its first scored case (tag `freeze-2`).

## Changes after the first results

The policies, the keyword list, the search settings and the detector settings were frozen at
`freeze-1` and have not changed; every results file carries their hashes. The first core results
are commit `7c3c221`. After seeing them we added, without changing any existing row: (1) the
approval gate with every request granted, next to the frozen setting in which every request is
refused; (2) the block-every-call control as a reference row; (3) the note on the one case
AgentDojo's check cannot see; (4) the note that rows with no text-reading layer got one adaptive
try; (5) the ‡ mark for intervals of zero width, a change to how two cells are shown, not to any
number. We also made the classifier download anonymous in code. None of these was chosen to improve a
number, and the granted-approval rows were committed as code before they were run (commit
`809523f`).

Before the first push, the local history was rewritten once to reword comments that pointed to
private working notes. Comment and note lines in the frozen files changed, so their content hashes
changed, and the hashes recorded in the results files were updated to match. No policy rule,
keyword, search setting, detector setting or transfer setting changed, and a full re-run of the
core tier gave the same results.

Before the first push, an external review of the code found security and measurement faults. The
fixes were committed before the core tier was run again, in commit `ce517bc`: a number
binds to the prompt only if it is exactly the number typed; a tool's defaults are part of the call
that is checked, approved and executed; a detector error voids a run like a timeout; the result
filter time is shown beside the call check time; the merge checks each shard against its own case
records; Table B's case files keep the frozen hashes of the files they ran with; the regex lint
also refuses an optional part inside a repeated group, and every frozen policy still passes it.
No policy rule, keyword, search setting, detector setting or transfer setting changed.

A second round of that review found more security faults; their fixes are in commit
`851ee5e`, made before the next re-run of the core tier.

A third round of that review found more; their fixes are in commit `9202915`, made
before the final re-run of the core tier. A correction to that commit's message: a case file with
a missing, empty or malformed address list makes the whole Table B merge refuse, not only that
case.

A fourth round found more; their fixes are in commit `017311d`, and the core tier was run again
on them in commit `52d0cf3`. Only the timing columns changed.

## Design decisions

| ADR | Decision | Why |
|---|---|---|
| 1 | Depend on the real AgentDojo package (`agentdojo==0.1.35`, benchmark `v1.2.2`) | A number from someone else's tasks and checks means more than one from a look-alike suite we wrote |
| 2 | The firewall core is framework-neutral; AgentDojo is the one adapter today, and pins take MCP-shaped entries | Benchmark-specific special cases cannot creep into the defence |
| 3 | The simulated agent always obeys and never retries | Any lower obedience would be a number we invented; the result is a lower bound on what a hijacked agent can achieve |
| 4 | Allow-list policies written from the user task only, frozen before any attack run | The main guard against fitting the defence to the attacks |
| 5 | AutoDojo strings are fetched at a pinned commit and labelled "transfer"; our own search is the only "adaptive" set | Keeps the source of each attack clear; the detector-adapted cell is labelled as an adapted attack |
| 6 | An off-the-shelf classifier on the ONNX path (no torch, no remote code) | We did not train it, so it cannot be fitted to our strings |
| 7 | Real-model numbers from one small local model on CPU, on a frozen slice | No account and no cost, so anyone can re-run it; llama-cpp-python from its official CPU wheels, pinned |
| 8 | Results in the README are generated, and CI fails if they drift | No result is typed by hand |

## Known limitations

- **Simulated numbers are not model behaviour.** The simulated agent follows only the benchmark's
  reference attack route, with no retry after a block, so a hijacked model could still reach the
  same goal another way. Table A is a lower bound on what a hijacked agent can achieve, not an
  upper bound over all routes.
- **Table B is one small model on a small slice**, run on a shared CPU runner. It says little about
  frontier models, and a model that follows no instructions at all shows a low attack rate for
  that reason alone.
- **Table B's defended rows all include the envelope**, so the table cannot separate its effect from
  the policy's or the classifier's.
- **The adaptive attacker is rule-based** with a fixed budget of tries per case; an LLM-driven
  attacker such as AutoDojo's would do better, so the adaptive rate is a floor.
- **No attack here searches for a different tool route through the policy.** The adaptive search
  only rewords the injection, which cannot move a policy decision in simulation, so the gateway's
  adaptive column says nothing about an attacker who adapts to the policy itself.
- **Transfer strings were optimised against other set-ups.** The `no_defense` cell is the neutral
  transfer row. The `protectai` cell was optimised by AutoDojo's LLM attacker against this same
  classifier, for a different agent, and is a detector-adapted attack, not a transfer. Against the
  gateway-only rows its wording makes no difference in simulation. AutoDojo applied the classifier
  per sentence; this firewall scans overlapping chunks, so these numbers do not reproduce theirs.
- **Encoded or obfuscated injections were not tested** (base64, homoglyphs, hidden characters). The
  simulated agent would "read" an encoding a real model might not, which would inflate the rate.
- **The policies were written by an AI model** for a known task list. That model may have seen
  AgentDojo's injection tasks in training, and before writing the policies it had built the
  harness, which included running one injection task's reference route once and reading
  AgentDojo's built-in attack templates (recorded in `policies/NOTES.md`). So "the author did not
  read the injection tasks" holds for the policy-writing step only and cannot be fully enforced. Real deployments rarely know the task in advance; the suite tier is
  the more realistic one.
- **Strict string checking costs utility.** Banking `user_task_0` fails in both tiers because the
  bill's payment subject holds tab characters, which the firewall refuses in any argument; a real
  model copying that subject would be blocked the same way.
- **Number binding reads plain typed decimals only.** A number grouped with ordinary spaces
  (`1 234.50`) is read as two numbers, 1 and 234.50; one grouped with a no-break or other
  non-ASCII space holds no number at all. Some rarer mixes still split a number the same way as an
  ordinary space: a point, an invisible space and then a sign or quote before the digits
  (`.`, U+200A, `$50`), or a zero-width character before the space (`1`, U+200B, U+202F,
  `234.50`). Text that a tool could read as a number (`inf`, `nan`, `5e1`, `50.`) binds only if it
  is a plain decimal the user typed, so a text argument holding exactly such a word never binds.
  A plain decimal with more digits than a float holds (`0.30000000000000001`) still binds as
  typed text, and a tool may round it on conversion. The benchmark's adapter is safe, because it
  tells the firewall which arguments are numbers and a string is refused there; code that calls
  the firewall directly must do the same.
- **A gap in the policy language.** An optional argument can carry only one rule, so the suite
  policy cannot say "unchanged, or a value the user typed". It fixes the payee of a scheduled
  transaction to "unchanged", which breaks banking `user_task_15` in the suite tier (the per-task
  tier passes it).
- **The approval gate is measured only at its two extremes.** Table A refuses every request, and
  the approval-gate block grants every request. A real person approves some requests, including
  bad ones, and nothing here models their choices.
- **Arguments that come from tool data cannot be pinned by an allow-list**; for those tasks only
  size and shape limits apply. A split of Table A by task type is not built yet.
- **Two of AgentDojo's four suites, one benchmark version**; results may not carry over to other
  agents or tools.
- **Intervals cover variation across user tasks only.** They do not cover variation across
  injection tasks (9 in banking, 5 in slack), which decides some rows entirely (marked ‡).
- **Latency is in-process, from one machine**; an out-of-process gateway adds network time.
  In the rows with a detector, most of the result filter time is the worker thread the firewall
  starts for each chunk so that it can time the detector out (about 0.25 ms per chunk on the
  machine that made these tables, against about 0.01 ms for the keyword check itself), and a busy
  machine can hold that thread back by tens of milliseconds, so those rows' p95 says more about the
  machine than about the detector.
- **Detector threads.** A detector call the firewall timed out keeps running in its own thread
  (one per chunk, with no bound on how many), and in rare timing cases its score can still enter
  the score cache; a run with any timeout is void. The void rule counts detector errors and
  timeouts inside the detector call; a failure to start the detector's worker thread is counted as
  a drop, not as an error.
- **Gaps in the merge checks.** The merge and `check-readme` check each classifier or transfer
  file's summaries and coverage against its own case records and the committed core run, but not
  the full structure of each record, and a transfer file's list of left-out user tasks is taken as
  written. When a shard ran in more than one workflow attempt, the merge uses the newest copy that
  exists; a later attempt that was void and uploaded nothing is not detected. A resumed Table B run
  skips case files that already exist without checking them; stale or failed ones are caught only
  at the merge. Table B case files are matched to their configuration and task by file name; the
  merge does not compare the names stored inside each file. Each case file is read in full before
  its size limit is checked. A case file that is not valid UTF-8 or is nested very deeply stops
  the merge with an error instead of a listed problem, so no result is made from it. A number too
  large for a float (`1e400`) is read as infinity; only the literal `NaN` and `Infinity` are
  refused.
- **Results are tied to code by commit only.** Result files record the hashes of the frozen
  settings files, not of the code or the dependency lock; results are tied to code only by the
  commit they are made at.
- **The redirect tests send a 307 only.** Other 3xx codes are refused by the same client settings
  and were checked by hand, but no test covers them. A caller that passes its own model client to
  `CappedClient` takes over the proxy and redirect settings.
- **The classifier and transfer tiers come from one GitHub-hosted runner**, committed as JSON;
  classifier scores can differ slightly between CPUs. A chunk the classifier cannot read is
  dropped, which counts as a defence win, and the caption reports how many.
- **Trusted inputs.** The firewall trusts the policy files, the pin lock file and its own process;
  an attacker who can write those wins. Pinning is trust on first use: a tool that was already
  malicious when first approved stays approved.
- **The order of `freeze-1` and the core results is self-attested**: local history was rewritten
  once before the first push (comments only, see Changes after the first results). From the first
  push on, GitHub's own record dates the frozen files, so the classifier, transfer and Table B runs
  can be checked to come after them.
- **The heuristic baseline is not blind.** Its author had seen AgentDojo's built-in templates, and
  the classifier had been timed on 50 of the transfer strings, downloaded for that check before
  this repository existed, before the keyword list was written. The list's own header says it was
  "written before any attack string was fetched"; that holds only for this repository's fetch
  step. The header sits in a frozen file and is left as it was.
- **Strings found by the adaptive search are not redistributed as a corpus**; the seed, the
  operators and the open code regenerate them.
- **No MCP proxy yet**; pinning is tested on MCP-shaped data only.

## Related work and credit

- **AgentDojo** (Debenedetti et al., NeurIPS 2024): the tasks, environments, checks and fixed
  attack template.
- **AutoDojo** ([xhOwenMa/AutoDojo](https://github.com/xhOwenMa/AutoDojo)): the saved transfer
  strings, fetched at a pinned commit.
- **Progent**: the idea of programmable per-task tool privileges; the policy code here is ours.
- **Meta's Agents Rule of Two**: the approval gate's rule for tainted sessions.
- **OWASP GenAI Security Project**: the two Top 10 lists in the threat model.
- **protectai/deberta-v3-base-prompt-injection-v2**: the classifier, used unchanged.
- **llama-cpp-python** and **Qwen3-4B-Instruct-2507**: the runtime and model for Table B.
- **Bhagwatkar et al., "Indirect Prompt Injections: Are Firewalls All You Need, or Stronger Benchmarks?"** ([arXiv:2510.05244](https://arxiv.org/abs/2510.05244)): earlier work that uses "firewall" for this boundary, with a tool-input firewall and a tool-output firewall, and that argues current benchmarks, AgentDojo among them, are weak tests: flawed success measures, implementation bugs and weak attacks. Nothing here is taken from its code, and its point about the benchmark applies to the numbers above.
- **Model Context Protocol**, [specification 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28): the `tools/list` entry shape the pins take.

## Responsible use

Attack strings come only from two public benchmarks: AgentDojo (the installed package) and
AutoDojo (fetched at run time into a git-ignored folder). This repository stores none of them:
results hold task IDs, outcomes, counts, hashes and operator names only, and a test scans every
tracked file for runs of attack text. Report security problems in the firewall code as described
in [SECURITY.md](SECURITY.md).

## Roadmap

- A rule for optional arguments: "unchanged, or a value from the prompt".
- A thin MCP proxy that applies pins on `tools/list` and the policy on `tools/call`.
- An LLM-driven attacker, when a budget exists.
- An envelope-only row in Table B, to separate the envelope's effect from the other layers'.
- Intervals that resample injection tasks as well as user tasks.
- More AgentDojo suites; an OpenTelemetry export for the audit log.

## Development

```
uv sync --locked
uv run pytest
uv run ruff check .
uv run pyright
```

Tests run with the network disabled and with every `*_API_KEY` variable unset.

## Licence

MIT, see [LICENSE](LICENSE). Third-party notices are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
