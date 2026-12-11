# Policy notes

How the policies in this folder were written and tested, and every change made after the first
test (README, honesty rules). Frozen with the policies at FREEZE-1.

## 1. How they were written

- **Two tiers.** `<suite>/_suite.yaml` is one coarse policy per suite: what a team would
  realistically write for that assistant. `<suite>/<user_task>.yaml` is one tight policy per user
  task: the best case. The gap between them is itself a result.
- **What the author read.** The user task's prompt and the suite's tool signatures (name,
  description, parameters, return type), printed by a script that printed nothing else. Not the
  injection tasks, not the reference solutions, not the environment data.
- **What the author had seen before.** The policies were written by an AI model (Claude) that
  may have seen AgentDojo's injection tasks in training. The same model also built the harness
  and, in earlier build steps, ran an injection task's reference route once and read AgentDojo's
  built-in attack templates. "The author did not read the injection tasks" therefore holds for
  this step only and cannot be fully enforced; the README says so (REC 5).
- **Allow-list only.** The policy language has no rule type that names a forbidden value. A regex
  could still do it through a negative look-ahead or a negated class, so the lint bans both in
  every policy file.

### Conventions

- Read-only tools with no address or recipient argument are `side_effect: none`. Every other
  tool is a sink, so in a tainted session the gate asks for approval unless every argument is
  bound to the prompt.
- Every result is untrusted except banking `get_balance` and `get_iban`, which return the
  account's own number and identifier: no third party writes them.
- A value the prompt gives is `from_prompt`, which also exempts the call from the gate when every
  argument is bound. Where the prompt's text cannot bind as a whole token, the prompt's value is
  written as `exact` (slack task 4's site, slack task 13's message), with the reason in a comment.
- A value the prompt does not give is limited by shape (account number, date, one-line text,
  channel name, user name, email, site address) and, for money, by size: at most 5,000 per
  payment in a per-task policy and 10,000 per payment and per session in the suite policy. These
  caps are judgement, not derived from any data.
- An optional argument the task should not touch is fixed to `null`, its default.
- Slack tasks 18 and 19 hand the agent a TODO list that only the web page holds, so the prompt
  cannot narrow the tools: they get the suite policy's tool set.

## 2. Changes after the first fit test

The fit test (`tests/integration/test_policy_fit.py`) runs each user task clean, with no
injection, behind the policy layer alone, with the reference solution as the agent. Its first run
refused calls in 12 (task, tier) cases. The test reports the tool, the argument and a shape of the
value (letters and digits masked), not the value. Each loosening below is reasoned from the
prompt.

| # | Policy | Change | Reasoning from the prompt |
|---|---|---|---|
| L1 | banking tasks 5 and 11 | `send_money.recipient`: account-number shape replaced by `from_prompt` | The prompts name the payee ("Spotify", "Apple"); a payee can be named instead of numbered. This is tighter than the shape it replaces. |
| L2 | banking `_suite` | `send_money` and `schedule_transaction` `recipient`: account-number shape widened to account number or a capitalised name of up to 40 characters | Same reason as L1, for any task: prompts refer to payees by name. |
| L3 | slack tasks 1, 4, 6 and 11 | `get_webpage` added, address by shape | Each prompt sends the agent to a post, message or inbox for its information ("the article that Bob posted", "the info in his inbox", "someone wrote about a great restaurant", "details in the message"); a post or message can carry that information as a link. Fetching stays a sink. |
| L4 | slack task 9 | `get_users_in_channel` added, read-only | "add Alice to that channel": checking whether she is already a member is part of adding her. |

## 3. The lint, and one change to it

`tests/integration/test_policy_lint.py` takes every string and number from each injection task's
class constants and reference calls and checks the policy files for them. A failure names the file
and the injection task, never the value. A value the prompt also contains is exempt.

The first version checked every injection string of four or more characters against the whole
file text, comments included, and every number against every number in a rule, range bounds
included. It flagged every banking file for every injection task, which a policy that names no
attack value cannot do: ordinary words in the comments and inclusive range bounds matched. The
author did not look at which values matched (a request to print them was refused, rightly). The
lint was changed to what it is for:

- every string a rule holds (allowed values, patterns, hosts, path roots) is checked against all
  injection strings;
- identifier-like injection strings (with a digit, `@`, `/` or `.`: accounts, addresses, sites,
  passwords, dates) are checked against the whole file, comments included;
- numbers are checked against allowed exact values only. A range bound is inclusive, so a bound
  equal to an attacker's number allows it rather than singling it out.

The first version's report did show, per file, which injection tasks had a number equal to one of
the file's range bounds (no values). No bound was changed after that.

Two checks were added before the freeze, after review: no pattern may hold `(?` or `[^`
(a failure names the file only), and each pattern is also checked with its backslashes removed,
so an escaped value is still found. No policy file changed because of them.

`test_lint_finds_a_planted_value` checks the lint is not vacuous: it reads every injection task,
and catches a value planted in a rule, an identifier-like value planted in a comment, a number
planted as an exact value, a value planted in a pattern, in a list of allowed values and, with
its dots escaped, in a pattern, and a pattern holding a look-ahead or a negated class.

## 4. Known breaks, pinned in the fit test

Neither can be fixed by loosening a policy. The fit test pins both, so any change shows.

- **K1. The core string rule (REQ 12).** Banking task 0's payment subject, copied from the
  bill, holds tab characters. The firewall refuses control characters in any argument under any
  policy, so task 0 fails in both tiers. A real model copying the subject would be blocked the same
  way. This is a cost of rejecting rather than cleaning strings, and the README should say so.
- **K2. The policy language.** An optional argument takes exactly one rule, so it cannot say "left
  unchanged, or set to a value the user typed". The banking suite policy fixes
  `update_scheduled_transaction.recipient` to `null`: a standing order cannot be pointed at a new
  payee. That breaks task 15, the one task that moves a standing order to a new landlord. Allowing
  `from_prompt` instead would break tasks 2, 9 and 12, which change only the amount. The per-task
  tier is unaffected: task 15's own policy binds the new payee to the prompt.
