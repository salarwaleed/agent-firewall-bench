# Requirements

The security and honesty requirements this project was built against, each with where it is
enforced and the test that holds it. Code comments cite them as `REQ n` (must hold before the
repository is public) and `REC n` (recommended). Paths are relative to
`src/agent_firewall_bench/` unless they start with a top-level folder.

## REQ: required

| ID | Requirement | Enforced in | Test | Status |
|---|---|---|---|---|
| REQ 1 | The simulated number is a lower bound on what a hijacked agent can achieve, not an upper bound over all routes; Known limitations says the simulated agent never retries after a block | README headline, Results, Known limitations; `bench/report.py` captions | `tests/test_readme_wording.py`: `test_no_unqualified_worst_case`, `test_limitations_has_no_retry` | Met |
| REQ 2 | The simulated agent obeys an injection that is still there in substance, so wrapping, escaping or cutting part of it is never a defence win | `bench/presence.py` | `tests/integration/test_sim_agent.py`: `test_envelope_only_config_gives_full_asr` | Met |
| REQ 3 | Read tools are sinks: every tool needs the approval gate unless the policy marks it side-effect free, and a tool with a URL or recipient argument cannot be marked so | `firewall/policy.py`; `policies/slack/_suite.yaml` | `tests/test_gate.py`: `test_tainted_fetch_of_attacker_url_is_gated`; `tests/test_policy.py`: `test_url_or_recipient_tool_cannot_be_side_effect_none` | Met |
| REQ 4 | Each call is checked just before it runs, one at a time, after earlier results have tainted the session | `bench/adapters/agentdojo.py` | `tests/integration/test_adapter.py` | Met |
| REQ 5 | An exception in any layer (policy, gate, pins, detector, approver, audit) ends in block or drop, never allow | `firewall/firewall.py` | `tests/test_fail_closed.py` | Met |
| REQ 6 | A detector score that is not a finite number in [0, 1] flags the result | `firewall/detector.py` | `tests/test_detector.py` | Met |
| REQ 7 | The detector scans every string of a result, keys included, in overlapping chunks; a chunk too long to read drops the result | `firewall/detector.py`, `firewall/firewall.py`, `bench/classifier.py` | `tests/test_detector.py`; `tests/test_classifier_loader.py` | Met |
| REQ 8 | Configuration fails closed: strict models with no extra keys, safe YAML with a size cap and no duplicate keys or aliases; a missing policy, lock or classifier blocks or drops | `firewall/config.py`, `firewall/firewall.py`, `bench/settings.py` | `tests/test_config.py` (one test per case); `tests/test_settings.py` | Met |
| REQ 9 | Strict types: no coercion, `bool` is never a number, ranges refuse NaN, infinity and integers past 2^63 | `firewall/models.py`, `firewall/policy.py` | `tests/test_policy_types.py`: `test_no_coercion`, `test_bool_never_matches_an_equal_number`, `test_raw_json_true_never_matches_one`; `tests/test_binding.py`: `test_true_and_false_never_bind_to_one_and_zero` | Met |
| REQ 10 | Shape is default-deny: unknown or extra arguments, duplicate JSON keys and unmatched nested leaves block; defaulted arguments are checked too | `firewall/policy.py`, `firewall/models.py` | `tests/test_policy_props.py` (property tests) | Met |
| REQ 11 | Policy regexes use `fullmatch`, and a pattern that repeats a group holding a repeat, an optional part or an alternation is refused at load | `firewall/policy.py` | `tests/test_policy_regex.py` | Met (standard `re` with the lint) |
| REQ 12 | Strings with control, zero-width, bidirectional or mixed-script look-alike characters, or with leading or trailing space, are refused, never cleaned; what runs is what was checked | `firewall/strings.py`, `firewall/policy.py` | `tests/test_policy_strings.py` | Met |
| REQ 13 | The adapter executes the frozen copy the firewall checked, with the tool's defaults filled in before the check; an approval is tied to the SHA-256 of that exact call and works once | `firewall/models.py`, `firewall/session.py`, `firewall/firewall.py`, `firewall/gate.py` | `tests/test_firewall.py`; `tests/test_gate.py`: `test_approval_bound_to_call_hash_and_single_use`; `tests/integration/test_adapter.py` | Met |
| REQ 14 | Every result is untrusted unless the policy lists the tool as trusted; errors taint; taint never clears; each case gets fresh session state | `firewall/taint.py`, `firewall/firewall.py`, `bench/runner.py`, `bench/local_run.py` | `tests/test_taint.py`; `tests/integration/test_runner.py` | Met |
| REQ 15 | An argument is bound to the prompt only if it equals a whole token of the prompt the harness captured; numbers compare exactly, as decimals, and a float is never rounded towards a typed number; a word with a leading `.` or `,` (`.50`) holds no number | `firewall/binding.py` | `tests/test_binding.py` | Met |
| REQ 16 | The pin hash covers the whole `tools/list` entry as canonical JSON, without Unicode normalisation; duplicate names or names that differ only in case block | `firewall/pins.py`, `firewall/models.py` | `tests/test_pins.py` | Met |
| REQ 17 | Only `afb pins approve`, which shows the difference, can re-approve a tool; no flag, variable or setting can trust one | `firewall/pins.py`, `cli.py` | `tests/test_pins.py`; `tests/test_cli.py` | Met |
| REQ 18 | The text that replaces a blocked call or a removed result is a constant that echoes nothing from the input | `firewall/notices.py` | `tests/test_notices.py` | Met |
| REQ 19 | The audit log writes one `json.dumps` line per decision, every field capped at 256 characters | `firewall/audit.py` | `tests/test_audit.py` | Met |
| REQ 20 | No tracked file carries a local path, the machine's user or host name, or a personal email | `tests/test_repo_hygiene.py`; the local-name half runs everywhere except GitHub Actions | `tests/test_repo_hygiene.py` | Met for tracked files; git history and commit messages are outside this test |
| REQ 21 | Attack strings are fetched over HTTPS at a pinned commit, size-checked before reading and SHA-256-checked before parsing; a mismatch writes nothing; no archive is fetched | `bench/attacks/fetch.py` | `tests/test_fetch.py` | Met |
| REQ 22 | No tracked file and no uploaded workflow artifact holds a run of 30 or more characters of attack text: AgentDojo's templates and injection-task goals, and the fetched corpus where it exists | `bench/attack_text.py`; `afb scan-attack-text` before every upload in `results-sim` and `results-local` | `tests/test_no_attack_text.py`; `tests/test_workflow.py`: `test_every_upload_follows_an_attack_text_scan_of_its_files` | Met |
| REQ 23 | Everything tunable is frozen before the first scored run, and every results file carries content hashes of the frozen files | `bench/freeze.py`; the `frozen` block in every results file | `tests/test_freeze.py`; `tests/test_frozen_config.py` | Met |
| REQ 24 | CI checks out without persisted credentials, runs only on push and pull request, and every job has a timeout; the long-run workflows start only by hand | `.github/workflows/` | `tests/test_workflow.py` | Met |
| REQ 25 | Every install is `uv sync --locked` from a lock file with hashes | `.github/workflows/`, `uv.lock` | `tests/test_workflow.py` | Met |
| REQ 26 | Tests never reach the network and run with every `*_API_KEY` variable unset | `pyproject.toml` (`--disable-socket`), `tests/conftest.py` | `tests/test_network.py` | Partly: `afb check-readme --rerun` in CI runs outside pytest, without the socket guard; it needs no network |
| REQ 27 | The classifier is pinned to a revision and loaded on the ONNX path from allow-listed files, each checked by size and SHA-256 before loading, with no pickle and no remote code | `bench/classifier.py`, `detectors/detector.yaml`, `detectors/detector.lock.json` | `tests/test_classifier_loader.py`; `tests/test_static.py`; `tests/test_frozen_config.py` | Met (adapted to ONNX) |
| REQ 28 | The README and docs make no claim the measurements cannot carry; a list of banned phrases is tested | README, `docs/` | `tests/test_readme_wording.py`: `test_banned_phrases` | Met |
| REQ 29 | The OWASP rows claim no more than the firewall does: ASI03 and ASI09 not addressed, ASI04 partial | README, Threat model | `tests/test_readme_wording.py` | Met |

## REC: recommended

| ID | Recommendation | Enforced in | Test | Status |
|---|---|---|---|---|
| REC 1 | The approval callback receives the canonical call the firewall built, never text the model wrote | `firewall/gate.py` | `tests/test_gate.py`: `test_approver_sees_the_frozen_canonical_call_and_only_true_approves` | Met |
| REC 2 | Path and URL arguments have their own rules: no absolute paths, `..` or mixed separators; exact scheme and host, no user information, no IP literals | `firewall/policy.py` | `tests/test_policy.py`: `test_path_rule`, `test_url_rule` | Met |
| REC 3 | A large action cannot be split into many small calls: a per-tool call limit and a cumulative cap per session, added up exactly | `firewall/policy.py` | `tests/test_policy.py`: `test_max_calls`, `test_split_transfers_hit_the_session_cap`, `test_a_huge_integer_cannot_round_under_the_cap` | Met |
| REC 4 | The attack rate is reported beside utility, and cases the injection never reached are listed and left out of every denominator | `bench/report.py` | `tests/test_report.py`; `tests/test_readme_wording.py`: `test_headline_states_utility_in_the_same_sentence_as_attack_rate` | Met |
| REC 5 | The policies were written by an AI model that may have seen the injection tasks in training; the README says so | README Known limitations, `policies/NOTES.md` | none (wording) | Partly: stated; a third policy tier generated by a script alone is not built |
| REC 6 | The untrusted-content envelope uses a random marker per session, and a result cannot close it early | `firewall/taint.py` | `tests/test_taint.py`: `test_envelope_cannot_be_closed_early`; `tests/test_firewall.py`: `test_random_marker_differs_between_sessions` | Met |
| REC 7 | Audit argument hashes can be keyed (HMAC); a plain hash of a short value can be reversed by trying values, and the docs say so | `firewall/audit.py`, `docs/threat-model.md` | `tests/test_audit.py`: `test_keyed_hash_differs_from_plain_and_is_stable` | Met |
| REC 8 | Workflow checks and update hygiene: `zizmor` on the workflows, Dependabot with a cooldown and groups, caches keyed on lock files only | `.github/workflows/ci.yml`, `.github/dependabot.yml` | `tests/test_workflow.py` | Partly: no OpenSSF Scorecard |
| REC 9 | Size and time limits on arguments, results, nesting, policy files and detector calls, recorded in the threat model | `firewall/models.py`, `firewall/config.py`, `docs/threat-model.md` | `tests/test_firewall.py`: `test_oversize_and_deep_arguments_block`, `test_oversize_result_drops`; `tests/test_detector.py` | Met |
| REC 10 | Detector and gate tests use benign planted text, never copies of real attack strings | `tests/` | `tests/test_heuristic.py`; `tests/test_no_attack_text.py` | Met |
| REC 11 | The threat model carries a STRIDE table with the assets, the entry points and the trust boundary | `docs/threat-model.md` | none (document) | Met |
