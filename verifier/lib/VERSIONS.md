# Vendored dependencies (reproducibility)

The `verifier` build requires these libraries, vendored here so the repository
compiles offline (no `git submodule` / network needed by reviewers).

| Library | Source | Pinned revision |
|---|---|---|
| forge-std | https://github.com/foundry-rs/forge-std | `7fdf81f` (main, 2026-09) |
| solady | https://github.com/Vectorized/solady | `2afba69` (main, 2026-09) |
| kernel | https://github.com/zerodevapp/kernel | `03f7f5c` (tag **v3.1** — see note) |

> **Kernel version note.** `KernelZkLoginSigner` implements the 7579
> `IValidator`/`IHook` interfaces. The correct kernel line is **release/v3.1**
> (tag `v3.1`): in v3.0 the `postCheck` hook signature is
> `postCheck(bytes, bool, bytes)` (3 args), while v3.1+ uses
> `postCheck(bytes)` (1 arg) — matching `src/integrations/kernel/KernelZkLoginSigner.sol:144`.
> Building against v3.0 fails with "Function has override specified but does not
> override anything".

## Reproduce

```bash
cd verifier/lib
git clone --depth 1 https://github.com/foundry-rs/forge-std.git     # checkout 7fdf81f
git clone --depth 1 https://github.com/Vectorized/solady.git        # checkout 2afba69
git clone --depth 1 -b v3.1 https://github.com/zerodevapp/kernel.git kernel  # 03f7f5c
```

Remappings (`verifier/remappings.txt`):
`forge-std/=lib/forge-std/src/`, `solady/=lib/solady/src/`, `kernel/=lib/kernel/src/`.