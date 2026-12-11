# Changelog

Changes to frozen files are recorded here with the reason: a frozen
file that changes is a new freeze, a full re-run of everything that depends on it, and an entry
below. Every results file carries content hashes of the frozen files it was made with, and a test
checks them against the files as they are now.

## Unreleased

- `freeze-1`: policies (both tiers, both suites), the keyword list, the adaptive search settings,
  the detector settings and lock, and the transfer selection.
- Core-tier results of the simulated benchmark (`results/sim/`).
- Table B tooling: the slice rule and model lock (`src/agent_firewall_bench/bench/slice.yaml`,
  `local-model.lock.json`), awaiting the calibration on the run machine and `freeze-2`.
- Manual GitHub Actions workflows for the long runs: `results-sim` (classifier and transfer tiers)
  and `results-local` (Table B).
