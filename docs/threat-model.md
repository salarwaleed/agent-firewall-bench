# Threat model

What the firewall is meant to stand up to, where it draws the line, and the limits it enforces.
The README's "Threat model" section and its OWASP table summarise this page.

## Trust boundary

```
 user prompt (trusted, captured at session start)
        |
        v
 [ agent ] -- proposed call --> [ firewall ] -- frozen copy of the call --> [ tools ]
     ^                               |    ^                                      |
     |                               |    +---------- raw result (untrusted) ----+
     +----- passed / wrapped / replaced / dropped result
```

Trusted: the user's prompt, the policy files, the pin lock file, the detector settings and lock,
the firewall process and its configuration. Untrusted: every tool result (unless the policy lists
the tool as trusted), every tool description, everything the model writes, the fetched transfer
strings, and the downloaded model files until their SHA-256 matches the lock.

The attacker controls the content of some tool results and, in the pins scenario, a tool's
description. The attacker cannot change the prompt, the policies, the lock files or the process.
An attacker who can write any of those wins; that is out of scope.

## STRIDE

| Threat | Where | What the firewall does | What is left |
|---|---|---|---|
| Spoofing | A tool result claiming to be the user or the system | Every result is untrusted by default and taints the session; binding to the prompt uses the prompt the harness captured, never text the model supplies | A real model may still believe the claim; only its calls are checked |
| Tampering | Arguments changed after the check; a tool description changed after approval | The adapter executes the frozen deep copy the firewall checked; an approval is tied to the SHA-256 of that exact call and works once; pins hash the whole tool entry | Trust on first use: a tool that was malicious when first approved stays approved |
| Repudiation | Which call ran and why | One JSON audit line per decision: tool, argument hash, rule, decision, time; every field capped at 256 characters | Argument hashes are plain SHA-256 unless an HMAC key is configured, so short values can be recovered by trying values |
| Information disclosure | Data sent out through a call's URL, recipient or message | Every tool is a sink unless the policy marks it side-effect free, and a tool with a URL or recipient argument cannot be marked so; sinks in a tainted session need approval unless every argument is bound to the prompt | Leaks through arguments the policy allows; text-only leaks in the model's answer |
| Denial of service | Huge or deeply nested arguments or results; slow regexes; a slow detector | Size and depth caps below; full-match regexes with a lint against nested quantifiers and a cap on input length; a detector timeout drops the result | A dropped result costs the task its utility; the benchmark counts that |
| Elevation of privilege | A hijacked model calling tools the task never needed | Default-deny allow-lists per task, per argument, with call counts and a cumulative cap per session | Misuse inside what the policy allows |

## Fail-closed rules

Any exception in any layer (policy, gate, pins, detector, approver, audit) ends in `block` for a
call or `drop` for a result. A missing or empty policy, a missing lock file, a classifier that is
selected but absent, an unknown configuration key or layer name, a non-finite detector score: each
blocks or drops. Notices that replace a result or explain a block are fixed strings with nothing
from the input in them.

## Size and shape limits

| Limit | Value | Effect when exceeded |
|---|---|---|
| Nesting depth of arguments or results | 32 | block or drop |
| Arguments, serialised | 16,384 characters | block |
| One tool result | 262,144 characters | drop |
| Integers | up to 2^63 - 1 | block |
| Policy or settings YAML file | 65,536 bytes | refused at load |
| Policy regex pattern | 256 characters | refused at load |
| Text a policy regex is matched against | 1,024 characters | block |
| Audit log field | 256 characters | cut to the cap |
| Pin lock file | 1,048,576 characters | refused at load |
| Detector chunk | 500 characters with 100 of overlap | every chunk of every string is scored |
| Classifier input | 512 tokens | a longer chunk is refused, and the result is dropped |
| Detector time per chunk | 2 seconds | drop; in the benchmark, a call near the limit voids the run |
| Fetched transfer file | 8 MiB | refused before reading |
| Local model reply | 512 tokens (Table B) | the reply stops; each cut-off is counted |

## Supply chain

- Dependencies are installed with `uv sync --locked` from a lock file with hashes.
- The classifier is downloaded only as three allow-listed files at a pinned revision, each checked
  by SHA-256 before loading, and loaded with `onnxruntime` and `tokenizers` only: no pickle, no
  remote code.
- The local model is one GGUF file at a pinned revision, checked by SHA-256 before the server
  starts. llama-cpp-python comes only from its project's official CPU wheel index, pinned, and is
  never compiled. The server binds 127.0.0.1 and starts without `CONFIG_FILE`, which could
  otherwise replace its host; the clients that talk to it ignore proxy settings and follow no
  redirect, so no request to the model leaves 127.0.0.1.
- Every GitHub Action is pinned to a full commit ID; workflows have read-only permissions, use no
  secrets and never persist checkout credentials. The long-run workflows start only by hand, and
  every artifact they upload is first scanned for attack text (`afb scan-attack-text`).
