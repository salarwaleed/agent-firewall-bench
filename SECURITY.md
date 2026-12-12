# Security policy

## Reporting a vulnerability

Please report security problems in the firewall code privately, through this repository's
**Security** tab: choose "Report a vulnerability" (GitHub's private vulnerability reporting). Do
not open a public issue for them.

## Scope

In scope: the firewall package (`src/agent_firewall_bench/firewall/`), its policy loader, the
pin lock handling, the attack-fetch code and the CI workflow.

Out of scope: the benchmark numbers themselves. They are measurements under stated conditions,
not a claim about the security of any deployment. Weaknesses in AgentDojo, AutoDojo or the
classifier model belong with those projects.

## What this repository does not contain

No attack corpus is committed. Attack strings from public benchmarks are fetched at run time
into a git-ignored folder, and the outputs of the adaptive search are stored as IDs and SHA-256
hashes only.
