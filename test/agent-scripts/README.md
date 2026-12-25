# agent-scripts

`run.ps1` executes the real embedded scripts of `internal/agent/scripts` in new
processes, with stubs in place of the DSC cmdlets (`stubs.ps1`, real property
names, a warning in every cmdlet).

```
pwsh -NoProfile -File test/agent-scripts/run.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File test\agent-scripts\run.ps1
```

- `-Only '<pattern>'` runs the cases whose name matches.
- The two scripts that contain a meta-configuration are really compiled, never
  applied. This needs Windows PowerShell; elsewhere these cases print `SKIP`.
  `DSC_BENCH_INIT` can name a script that prepares a DSC compiler on a workstation
  that has one; CI does not use it.
- `cases-4-spike.ps1` runs `tools/agent-spike/spike.ps1` without `-Mutate` only.
- `pstest` lets Go tests run the same scripts through the real `psrun`.

The stubs prove that the scripts read the documented objects correctly. They do
not prove how DSC behaves: that is `doc/agent/VERIFY.md`.
