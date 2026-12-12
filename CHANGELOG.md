# Changelog

Changes to frozen files are recorded here with the reason: a frozen file that changes is a new
freeze, a full re-run of everything that depends on it, and an entry below. Every results file
carries content hashes of the frozen files it was made with, and a test checks them against the
files as they are now.

## Unreleased

- `freeze-1`: policies (both tiers, both suites), the keyword list, the adaptive search settings,
  the detector settings and lock, and the transfer selection.
- Core-tier results of the simulated benchmark (`results/sim/`).
- Table B tooling: the slice rule and model lock (`src/agent_firewall_bench/bench/slice.yaml`,
  `local-model.lock.json`), awaiting the calibration on the run machine and `freeze-2`.
- Manual GitHub Actions workflows for the long runs: `results-sim` (classifier and transfer tiers)
  and `results-local` (Table B).
- Changes after the first results (commit `7c3c221`), with no frozen file and no existing row
  changed:
  1. the approval gate with every request granted, as two core-tier rows next to the frozen setting
     in which every request is refused, in a block of its own;
  2. the block-every-call control as a reference row in Table A, and in the headline;
  3. the note on the one case AgentDojo's check cannot see, generated under each Table A;
  4. the note that rows with no text-reading layer got one adaptive try, and the headline without
     an adaptive figure for the gateway;
  5. the ‡ mark for intervals of zero width, a change to how two cells are shown, not to any number.
  The granted-approval rows were committed as code (commit `809523f`) before they were run. The
  classifier download now sends no token.
- Before `freeze-2` and any Table B case: Table B's defended rows are labelled "+ envelope"; a
  model request that fails for a server or network reason re-runs its case once and then voids the
  merge, while a request the server rejects is kept and counted per row.
- Before the first push, with no frozen file and no results file changed: the local model's
  clients ignore proxy settings and its server starts without `CONFIG_FILE`, so both ends stay on
  127.0.0.1; `afb scan-attack-text` checks every workflow artifact for attack text before upload,
  and the attack-text test also covers AgentDojo's injection-task goals; `docs/requirements.md`
  lists the requirements and where each is enforced; `.gitattributes` keeps line endings LF.
- Before the first push, the local history was rewritten once to reword comments that pointed to
  private working notes. Comment lines in the frozen files changed, so their content hashes changed,
  and the hashes recorded in the results files were updated to match. No policy rule, keyword,
  search setting or detector setting changed, and a full re-run of the core tier gave the same
  results.
