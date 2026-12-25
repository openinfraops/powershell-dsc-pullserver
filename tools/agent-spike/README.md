# dsc-agent Windows spike

`spike.ps1` does, on a real node, what the agent relies on, and records the raw results
in one JSON file. It gives no verdict. It changes nothing without `-Mutate`, never
contacts the Internet, and needs Windows PowerShell 5.1 as an administrator. Windows
Server only.

**Take a snapshot of the VM first.** S05 removes the pull-server registration of the
machine. S10 puts the settings back, but nobody can read the registration key back from
the LCM. The configuration documents of the LCM are replaced, then removed.

## Run it

Keep the layout of the repository: S11 and S12 use `internal/agent/scripts`. They are
skipped when it is missing (a `scripts` directory next to `spike.ps1` also works).

```powershell
cd tools\agent-spike

# read-only
powershell -NoProfile -ExecutionPolicy Bypass -File .\spike.ps1 -Step S01,S09 -ResultsPath spike-results-2019.json

# full lab, about one hour and twenty minutes
powershell -NoProfile -ExecutionPolicy Bypass -File .\spike.ps1 -All -Mutate -ServerUrl https://<host> -WaitMinutes 20 -ResultsPath spike-results-2019.json

# some steps
powershell -NoProfile -ExecutionPolicy Bypass -File .\spike.ps1 -Step S02,S03 -Mutate -ResultsPath spike-results-2019.json
```

Send `spike-results-<os>.json` back; do not edit it. It goes to `doc/agent/spike/`. Read
it first: it has the names of the machine and of the pull server, and the proxy settings.
Registration keys and passwords are removed from it.

GitHub runs the full lab on Windows Server 2022 and 2025 when the script changes (job
`spike` of `agent-ci.yml`), without S04 and S06. Server 2016 and 2019, S04 and S06 are
for the maintainer.

## Steps

`-All` runs S01 to S09, S11, S12, S13, then S10. S13 waits at least 20 minutes twice, so
`-All -Mutate` takes at least 40 minutes, even with `-WaitMinutes 0`.

| Id | Mutates | What it does | VERIFY |
|---|---|---|---|
| S01 | no | LCM settings, versions, build number | V-021, V-031 |
| S02 | yes | certificate `CN=dsc-agent-spike` with a non-exportable CSP key, then an export | V-013 |
| S03 | yes | three ways to sign with it, as SYSTEM and as the administrator | V-036, choice of the signer |
| S04 | no | TLS 1.2, then TLS 1.3 allowed, with the client certificate; needs `-ServerUrl` | V-012 (RSA-PSS, TLS 1.3) |
| S05 | yes | neutral LCM settings, before and after | V-031 |
| S06 | no | waits `-WaitMinutes`, then the DSC events since S05; needs S05 | V-031 |
| S07 | yes | five names and forms of the MOF for `Start-DscConfiguration -Path` | V-030 |
| S08 | yes | a module under `Program Files`, as SYSTEM sees it | V-035 |
| S09 | no | WinHTTP, registry and environment proxy settings | V-008 |
| S10 | yes | puts the LCM settings back and compares each field | V-032, V-046 |
| S11 | yes | certificate made by `new-agent-certificate.ps1`, then encrypts and decrypts with it | V-013 |
| S12 | yes | the real scripts of the agent, as SYSTEM, with an apply that works and one that fails | V-031, V-041, V-042, V-043, V-045, V-048 |
| S13 | yes | a configuration that always fails, then waits to see if the neutral LCM tries again | V-049 |

A step without `-Mutate`, or without its input, is recorded with `skipped: true` and a
`reason`. `ok: true` only means that the step ran to its end.

## What it creates and removes

Each item is written in `created`, then in `removed`. A note says so when they differ.

- the directories `%TEMP%\DscAgentSpike` and `C:\ProgramData\DscAgentSpike` (only SYSTEM and
  the administrators can write in the second one: SYSTEM runs scripts from it). A
  directory left by an earlier run is deleted first;
- the certificate `CN=dsc-agent-spike`, and the one of S11, removed by thumbprint with
  their keys;
- the scheduled tasks `DscAgentSpike-s03`, `-s08` and `-s12`;
- the module `C:\Program Files\WindowsPowerShell\Modules\DscAgentSpikeModule`;
- the LCM settings and the configuration documents: restored, or removed, at the end even
  when a step failed. If a note says `the LCM is NOT restored`, go back to the snapshot.

## Older keys

`-CertProbe` and `-LcmProbe` still work and fill `certificate` and `lcm_neutral_probe`.
`os`, `lcm`, `mof_target_name`, `probes` and `notes` are always written. `-LcmProbe`
changes the LCM without `-Mutate`, as before.
