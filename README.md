# agent-firewall-bench

A small tool-call firewall for LLM agents, and a benchmark that measures it on
[AgentDojo](https://github.com/ethz-spylab/agentdojo) with fixed, transfer and adaptive attacks.

**Status: under construction.** No results exist yet; this README is replaced with the full
write-up once results are in.

Built with AI coding agents under my direction.

## Results

<!-- afb:results:start -->
_No results yet. This block is written by `afb reproduce --mode sim` from the files in `results/`; do not edit it by hand._
<!-- afb:results:end -->

## Development

Requires [uv](https://docs.astral.sh/uv/) and Python 3.11 or 3.12.

```
uv sync --locked
uv run pytest
uv run ruff check .
uv run pyright
```

Tests run with the network disabled and with every `*_API_KEY` variable unset. No hosted model is
called anywhere in this repository.

## Licence

MIT, see [LICENSE](LICENSE). Third-party notices are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
