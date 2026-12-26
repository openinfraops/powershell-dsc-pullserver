# dsc-agent

`dsc-agent` is a Windows service that **replaces the LCM's pull behaviour** on a
node while reusing the LCM's execution engine. It pulls configurations and
modules from an **unmodified** pull server, applies them, runs consistency checks
per policy, handles reboots per policy, and reports in the existing report
format. It neutralises the LCM so there is a single actor, and can restore it.

- **Platform: Windows only.** The shipped binary is `GOOS=windows` (amd64). The
  non-Windows stubs (`_other.go`) exist only so unit tests and the Linux CI job
  compile and run; they are **not** a Linux port. No code, documentation,
  packaging or test promises Linux support.
- **Supported node OS: server editions only** — Windows Server 2016, 2019, 2022,
  2025. Windows 10/11 client is not supported.
- The agent listens on **nothing** (no socket, no named pipe, no local HTTP).

## Install

One thing must be true on a node: **the LCM is neutral before the agent registers.**
Registering replaces the certificate the server knows for the node, and the agent
does nothing while the LCM is not neutral. Only the deployment neutralises the LCM,
with `dsc-agent lcm neutralise`; the service never does.

### With `install.ps1`

Write a `config.json` for your site (see [Configuration](#configuration)), then, in a
64-bit PowerShell as an administrator:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1 -ConfigTemplate .\site.json -KeyFile .\registration.key
```

- `-ConfigTemplate` is mandatory when the node has no `config.json`. An existing
  `config.json` is never overwritten. There is no built-in server URL.
- Without `-KeyFile` (or the variable `DSC_AGENT_KEY`) the node is not enrolled and
  the command to run is printed.
- The script checks everything it can before it changes anything, and stops at the
  first failure. If the certificate cannot be installed or the LCM cannot be
  neutralised, the node is not enrolled and the service is not started.

To **upgrade**, run `install.ps1` again next to the new `dsc-agent.exe`. The agent
never replaces its own binary. A node installed before the credentials were supported
has a certificate that cannot protect them: add `-KeyFile` to the upgrade to replace it.

### Credentials in a configuration

A node has one certificate. `install.ps1` runs `dsc-agent cert install`, which creates it
and puts it, with its key, in `LocalMachine\My`; `lcm neutralise` then tells the LCM to
decrypt credentials with it (`CertificateID`), and the enrolment gives it to the server,
which encrypts the `PSCredential` values of the MOF for this node only.

- The server learns the certificate from the TLS connection: over plain HTTP it cannot
  encrypt anything.
- After the enrolment the server must compile the configuration again. Until then the
  agent downloads the MOF but does not apply it when its credentials are encrypted for
  another certificate (`waiting_for_credentials` in `dsc-agent status`), and does not
  report a failure.
- The private key is also a file of `C:\ProgramData\DscAgent\certs`, which only SYSTEM
  and the administrators can read. The copy in the Windows store is not exportable.
- `lcm restore` and `uninstall` give the LCM its former certificate back.
  `uninstall --remove-cert` removes the certificate and its key from both places.

### Renewal of the certificate

The certificate lasts one year. **The server decides when it changes**: enable the
certificate rotation in its settings, or use the renewal button of a node. It also needs
the validation of client certificates; without it the server refuses every rotation.

At the next refresh the agent creates a certificate, puts it in the Windows store, and
gives it to the server over a connection made with the current one. Then it uses the new
one (event 1500). The LCM changes later, with the first MOF whose credentials are
encrypted for the new certificate: until then it needs the former one to read the
configuration it applied. The former certificate stays in the Windows store until the
next rotation.

When the answer of the server is lost, or the service stops in the middle, the next
refresh asks the server which of the two certificates it knows and ends the rotation.
Event 1501 says that a rotation failed, or that the certificate ends within 30 days and
the server does not ask for another one.

### With another tool (GPO, Ansible, SCCM)

Run the same steps, in this order, and stop when one exits with a code other than 0:

1. write `C:\ProgramData\DscAgent\config.json` (UTF-8), and check it with
   `dsc-agent config validate`;
2. copy `dsc-agent.exe` to `C:\Program Files\DscAgent\` (stop the service first when
   it exists);
3. `dsc-agent install`: creates or updates the service, the directories and their
   ACLs. Without a valid `config.json` it changes nothing;
4. `dsc-agent cert install --renew`: puts the agent certificate in the Windows store. On
   an upgrade without a registration key, leave `--renew` out;
5. `dsc-agent lcm neutralise`: saves the current LCM settings in the state file, makes
   the LCM inert and reads it back. It exits with 0 only when the LCM is neutral;
6. `dsc-agent enroll --key-file <path>`: refuses to run, without reading the key, when
   the LCM is not neutral;
7. `sc.exe start DscAgent` (or the service module of your tool).

### Open point: the LCM after a failed apply

Microsoft documents that `ApplyOnly`
[only takes effect once an apply has succeeded](https://learn.microsoft.com/powershell/dsc/managing-nodes/metaconfig):
until then DSC keeps trying. After a failed apply the neutral LCM could therefore act by
itself, next to the agent. This is **not known yet** (`VERIFY.md`, V-049; spike step
S13) and the agent does nothing about it.

### When the service fails

Windows restarts the service 1, 5 and 15 minutes after a failure. `dsc-agent install`
also asks for these actions when the service stops by itself with an error (not only
when it crashes). Microsoft documents that this second setting
[takes effect the next time the system is started](https://learn.microsoft.com/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag):
until the first reboot after the installation, a service that stopped with an error
stays stopped. Monitor the service state.

### Uninstall

`dsc-agent uninstall` stops and removes the service and the Event Log source, puts the
saved LCM settings back unless `--keep-lcm-neutral` is given, keeps the data unless
`--purge` is given, and removes the agent certificate only with `--remove-cert`.

`lcm restore` and `uninstall` print what was restored and what is left to you. The
registration key cannot be read back from the LCM, so it is never restored; file
shares, partial configurations and legacy download managers are listed but not
restored. When a restore fails, the saved settings are printed.

## Configuration

The config file is `C:\ProgramData\DscAgent\config.json` (overridable with
`--config`). Unknown keys are rejected; invalid values are rejected (see
`dsc-agent config validate`).

```json
{
  "server_url": "https://dsc.contoso.local:8080",
  "log_level": "info",
  "log_max_mb": 10,
  "log_files": 5,
  "mof_retention": 3,
  "enrolment_timeout_hours": 72,
  "proxy": { "url": "", "bypass": ["<local>"], "credential_ref": "" },
  "policy": {
    "configuration_mode": "ApplyAndMonitor",
    "refresh_interval_minutes": 30,
    "consistency_interval_minutes": 15,
    "reboot_if_needed": false,
    "action_after_reboot": "ContinueConfiguration",
    "allow_module_overwrite": false,
    "max_download_mb": 500,
    "status_retention_days": 10
  }
}
```

- `server_url` must be HTTPS.
- `proxy.url` empty means **no proxy**. The proxy comes only from this config,
  never from WinHTTP or the per-user proxy.
- **One configuration per node.** `Start-DscConfiguration` replaces the current
  configuration of the node, so two configurations cannot both stay enforced. When the
  server returns more than one for a node, the agent applies none, keeps the one that
  is applied, goes on checking it, and reports `Failure` with
  `DscAgentWarning = multiple-configurations-unsupported`. Partial configurations are
  not supported either.
- The registration key is **never** stored in the config, the state file or the
  logs. It is held only as a machine-DPAPI-protected pending file until
  enrolment succeeds, then destroyed.

## CLI

```
dsc-agent version
dsc-agent config show|set <key> <value>|validate [<path>]
dsc-agent enroll [--key-file <path>] [--cancel]
dsc-agent status
dsc-agent update-configuration [-verbose]   # ask the server now, apply what changed
dsc-agent start-configuration [-verbose]    # apply the configuration again now
dsc-agent diagnose
dsc-agent cert install [--renew]
dsc-agent lcm show|neutralise|restore
dsc-agent logs --tail <n>
dsc-agent install
dsc-agent uninstall [--purge] [--keep-lcm-neutral] [--remove-cert]
dsc-agent run                 # the service entrypoint (not run by hand)
```

- `status` reads the state file (enrolment state, last run, run history).
- `diagnose` runs the read-only D1–D7 checks (LCM state, proxy sources,
  connectivity, encryption certificate, pending reboot, DSC event log, agent
  self-check) and prints one JSON document with `{ id, status ok|warn|fail|unknown,
  summary, details, duration_ms }` per check.
- `logs --tail N` prints the last N JSON log lines.
- `status` also prints what the last check of the LCM saw. While it is `not_neutral`
  or `unreadable`, the service does nothing: no registration, no cycle, no report. It
  resumes by itself at the next cycle once the LCM is neutral.
- `lcm neutralise` records the previous LCM settings in the state file first and never
  overwrites them; `lcm restore` re-applies them (works offline) and reads them back.
- Once the LCM is neutral, `lcm neutralise` cleans what it left: it removes the pending
  configuration and moves the DSC history to `lcm-history\<date>` in the data directory
  of the agent. `Current.mof` and `Previous.mof` stay. This only happens when the LCM was
  just neutralised or when the agent never applied anything, so an upgrade does not touch
  the documents and the history of the agent. A problem is a warning, not a failure.
  `lcm restore` does not put the history back.

## Reboots

A reboot is only ever started because an apply made by the agent (a new configuration
or the correction of a drift) asked for one. A reboot that Windows Update or another
program waits for is shown by `diagnose` (D5) and never started.

| Setting | Behaviour |
|---|---|
| `reboot_if_needed = true` | the state is saved and the report sent, then Windows restarts after 30 seconds. An unreachable server does not cancel the reboot: the report is kept and sent at the next start |
| `reboot_if_needed = false` (default) | never reboots; the report says `RebootRequested` until somebody restarts the machine |
| `action_after_reboot = ContinueConfiguration` (default) | after the restart the stored configuration is applied again at once, before any refresh, without needing the server |
| `action_after_reboot = StopConfiguration` | after the restart the agent waits for its next normal cycle |

- While a reboot is waited for, the same configuration is not applied again and the
  consistency check does not run. A new version from the server is applied normally.
- It does not matter who restarted the machine.
- **Safety stop:** after 5 consecutive reboots for the same version of a configuration
  the agent stops rebooting and reports `Failure` with `DscAgentWarning = reboot-loop`.
  A new version, or an apply that does not ask for a reboot, resets the count.
- A restart that was started and then cancelled (`shutdown /a`) is not started again for
  the same apply: the node goes on reporting `RebootRequested` until it restarts.
- `install.ps1` prints a warning when the LCM treated reboots otherwise than the new
  `config.json`.

## Logging

Structured JSON lines to `C:\ProgramData\DscAgent\logs\agent.log`, size-rotated
(default 10 MB × 5). Secrets (registration key, proxy credentials, MOF/module
content, certificate private data) are never logged; strings from the server or
scripts are sanitised and capped.

### Event Log IDs

Source `DscAgent`, log `Application`. Only warnings, errors and lifecycle events
go there.

| ID | Meaning |
|---|---|
| 1000 | service started |
| 1001 | service stopped |
| 1100 | enrolment success |
| 1101 | enrolment refused/failed |
| 1200 | configuration applied |
| 1201 | apply failed |
| 1202 | drift detected |
| 1203 | configuration execution started |
| 1300 | reboot requested |
| 1301 | reboot performed |
| 1400 | LCM not or no longer neutral |
| 1500 | certificate rotated |
| 1501 | certificate problem, or no signer for the applied configurations |
| 1600 | server unreachable (rate limited) |
| 1700 | a stored MOF, or its run copy, is not trusted |
| 1900 | any other warning or error |

### Which configuration was executed, and when

Each execution leaves two records: 1203 just before `Start-DscConfiguration`, then 1200 or
1201 with the result. Both have the name of the configuration, the SHA-256 of its MOF, the
job id, the reason (`server`, `drift`, `integrity_repair` or `after_reboot`) and, when it
replaces another content, the previous name and checksum. They are in the log file (JSON) and
in the Windows event, so they outlive the rotation of the file. A 1203 without a result means
that the machine or the service stopped during the execution. A 1201 without a 1203 means
that nothing was executed (download, module). The text of an error is only in the log file:
every user can read the Application log. The state file keeps the name and the checksum of
the last 50 runs.

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'DscAgent'; Id = 1200, 1201, 1203 } |
    Format-List TimeCreated, Id, Message
```

These records are as reliable as the machine: a local administrator can erase them. Forward
the events to a collector when they have to serve as evidence.

### Which reports the server lists

The console lists the reports whose `StatusData` has an entry. The agent sends one for
every apply and every consistency check. A refresh that applied nothing sends
`StatusData: []`, like the LCM: it only updates the last communication of the node. It
still sends an entry when the outcome changed since the last one the server received
(status, errors, checksum, reboot, warnings), and once a day if no other report carried
one.

## Switching to another configuration

Bind the node to another configuration on the pull server: the agent takes it at its next
refresh, like the LCM, because it sends the checksum of what it has without a name. It goes on
checking the former configuration until the new one is applied, and tries again at each
refresh. A node in maintenance or behind a closed gate switches afterwards. A node bound to
nothing keeps what it has, and each refresh logs that nothing can be downloaded.

DSC does not undo the former configuration: what it installed stays, unless the new one removes
it. When both configurations have the same MOF, nothing is executed and the former name stays
in the records. One configuration at a time: a second one, bound in addition, is not seen.

## Modules

Before an apply the agent reads the modules that the MOF names and downloads from the pull
server those that the node does not have, in
`<Program Files>\WindowsPowerShell\Modules\<name>\<version>`. Before the download it checks that
this directory is in the module path that Windows PowerShell uses for the service, from the
`PSModulePath` of the machine in the registry. If an administrator removed it, nothing is
applied and the report asks to add it; the agent never changes `PSModulePath`. A module in
any other directory of that path counts as present. Several versions live side by side; the agent never removes one. `PSDesiredStateConfiguration` is part of Windows and is
never downloaded. With `allow_module_overwrite` a version already there is downloaded and
replaced at each new configuration. When a module cannot be installed nothing is applied, and
the report says which one.

## MOF integrity and its limit

The applied configuration is stored under
`C:\ProgramData\DscAgent\work\configs\<name>\<checksum>\` and the hash is recorded
in the state file. Before each apply the MOF is copied into a per-run directory
(`run\<jobId>\`) and the copy is verified. At each cycle the stored MOF is
re-hashed; a mismatch raises Event ID 1700 and a report entry. Retention keeps the
last `mof_retention` versions (default 3).

After a successful apply the agent also **signs** `dscagent-mof-v1|<configuration
name>|<checksum>|<agent id>` with its certificate key and keeps the signature in the
state file. It is checked at each cycle, before a drift correction and before the resume
after a reboot. A stored MOF that is not trusted is never applied: the next refresh
downloads and applies it again, and signs it again. When the server is not reachable the
agent changes nothing. The report says why, in `AdditionalData`, key `DscAgentIntegrity`,
also when the repair succeeded in the same run:

| Value | Meaning |
|---|---|
| `mof_integrity_failure:<name>` | the stored bytes do not have the recorded checksum |
| `signature_invalid:<name>` | the recorded signature does not verify |
| `signature_unverifiable:<name>` | there is a signature, but no signer to check it |
| `signer_unavailable` | this run could not sign or verify; only the hash is checked |

**Until the Windows non-exportable key is in use (R8), the signature uses the software
key stored on disk, so it does not stop a local administrator.** It detects accidental
corruption, a state file copied from another machine, and a swapped checksum.

**Documented limit:** these protections detect accidents and naive tampering.
A local administrator, or code running as SYSTEM, can still alter the MOF, the
state file, the LCM's own copies, or use the certificate key to sign. Real
protection is MOF **signing by the server** (a later release). The agent's copy
is for audit, comparison and retry, not a replacement for the LCM's own copies.

## Distribution (unsigned pre-release)

First releases are **unsigned**. Distribute the `.exe` (and `install.ps1`) with
their SHA-256 checksums. Verify before running:

```powershell
Get-FileHash .\dsc-agent.exe -Algorithm SHA256
# compare against the published checksum
```

Notes:

- **SmartScreen** may warn about an unsigned binary; the operator can "More
  info → Run anyway". This is expected for an unsigned pre-release.
- **AppLocker / WDAC** may block an unsigned binary; allow the
  `C:\Program Files\DscAgent\dsc-agent.exe` path or sign the binary in a later
  release.
- The binary sets version/commit via `-ldflags`; `dsc-agent version` prints it.

## Troubleshooting

- **Enrolment stuck in `pending`:** the server may be in `deny` mode or the node
  `pending_reregistration`. Open a registration window or change the mode; the
  service retries with backoff and does not fall back to anything unsafe.
- **`nothing is applied yet: the server did not release a configuration`:** the node is
  fine. Look on the server at its ring (gate, freeze, approval), its tag and its
  re-registration.
- **`the DSC history of this node cannot be read`:** seen on nodes that come from the
  LCM. The agent then relies on the state of the LCM and on `Test-DscConfiguration`. To
  repair the history, stop the service, move
  `C:\Windows\System32\Configuration\DSCStatusHistory.mof` and the content of
  `...\Configuration\ConfigurationStatus` elsewhere, and start the service.
- **`status` shows no run:** confirm the service is running and the intervals
  have elapsed; check `logs --tail`.
- **Apply failures:** check the report (`Status` is never fabricated) and the
  Event Log IDs 1201/1202. The agent keeps the previous applied configuration.
- **Diagnostics:** run `dsc-agent diagnose`; it reports connectivity, certificate,
  LCM and pending-reboot verdicts without mutating anything.

## Reference docs

- Wire protocol: `doc/dsc-protocol-spec/`.
- Server behaviour the agent meets: `internal/routes/dsc_routes.go`,
  `internal/dsc/*.go` (read-only reference).
- Certificate requirements for credential encryption:
  `doc/dscpull/configuration-repo.md`, `doc/dscpull/security.md`.
- Assumptions only a Windows lab can confirm: `doc/agent/VERIFY.md`.
- Lab test plan: `doc/agent/LAB-TESTS.md`.
- Anything needing a server change: `doc/agent/SERVER-NEEDS.md`.
