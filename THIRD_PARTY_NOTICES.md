# Third-party notices

This repository vendors no third-party code or data. The projects below are used as a pinned
package dependency or fetched at run time into a git-ignored folder. Their notices are reproduced
here because this project builds on them.

## AgentDojo

- Use: Python package dependency, pinned to `agentdojo==0.1.35`; benchmark version `v1.2.2`.
  Tasks, environments and built-in attack templates come from the installed package and are not
  copied into this repository.
- Source: https://github.com/ethz-spylab/agentdojo
- Paper: Debenedetti et al., "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection
  Attacks and Defenses for LLM Agents", NeurIPS 2024 Datasets and Benchmarks Track.
  https://arxiv.org/abs/2406.13352
- Licence: MIT

```
MIT License

Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## AutoDojo

- Use: saved injection strings are fetched at run time from one pinned commit
  (`aa458794b7eb7f082e94daeac4c0f55bfc0c90cc`) into a git-ignored cache. They are not
  redistributed; only their SHA-256 checksums are committed.
- Source: https://github.com/xhOwenMa/AutoDojo
- Paper: https://arxiv.org/abs/2606.15057
- Licence: MIT

```
MIT License

Copyright (c) 2026 Xinhang Ma, Taoran Li, Chaowei Xiao, Zhiyuan Yu, Ning Zhang, and Yevgeniy Vorobeychik

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## protectai/deberta-v3-base-prompt-injection-v2

- Use: optional `detector` extra. The ONNX weights and tokenizer are downloaded at run time from
  Hugging Face at revision `90c9989b1a342275dd0d1a95aad283c04e075671` and are not redistributed.
- Source: https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2
- Licence: Apache License 2.0, https://www.apache.org/licenses/LICENSE-2.0

## Qwen3-4B-Instruct-2507 (GGUF build)

- Use: optional `local` extra, for Table B. One GGUF file, `Qwen3-4B-Instruct-2507-Q4_K_M.gguf`,
  is downloaded at run time from Hugging Face (`unsloth/Qwen3-4B-Instruct-2507-GGUF`, revision
  `a06e946bb6b655725eafa393f4a9745d460374c9`), checked against its SHA-256 in
  `src/agent_firewall_bench/bench/local-model.lock.json`, and not redistributed. Base model:
  `Qwen/Qwen3-4B-Instruct-2507`.
- Source: https://huggingface.co/unsloth/Qwen3-4B-Instruct-2507-GGUF
- Licence: Apache License 2.0, https://www.apache.org/licenses/LICENSE-2.0

## llama-cpp-python

- Use: optional `local` extra, pinned to `llama-cpp-python[server]==0.3.22` from the project's
  official CPU wheel index; it serves the local model on 127.0.0.1. Not redistributed.
- Source: https://github.com/abetlen/llama-cpp-python
- Licence: MIT
