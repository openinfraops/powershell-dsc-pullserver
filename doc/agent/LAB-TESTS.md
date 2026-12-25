# dsc-agent — Windows lab test plan

The tests here can only be run on a real Windows node against a real server
(usually a local IIS instance). Each row: unique id, Windows version, scenario,
expected result, and a result column left empty until the maintainer records the
outcome. Lab results also feed `VERIFY.md` for the assumptions they confirm.

> Lab results and assumptions must never be claimed as confirmed by an agent
> that cannot run on Windows; they are recorded here for the maintainer to fill.

## Matrix

| ID | Windows version | Scenario | Expected result | Result |
|---|---|---|---|---|
| LT-001 | Server 2016 | Install the `DscAgent` service (install twice to confirm idempotency), start/stop and uninstall. | Service installed/removed cleanly; second install is a no-op update; event-log source registered. | |
| LT-002 | Server 2019 | Install the `DscAgent` service (install twice to confirm idempotency), start/stop and uninstall. | Service installed/removed cleanly; second install is a no-op update; event-log source registered. | |
| LT-003 | Server 2022 | Install the `DscAgent` service (install twice to confirm idempotency), start/stop and uninstall. | Service installed/removed cleanly; second install is a no-op update; event-log source registered. | |
| LT-004 | Server 2025 | Install the `DscAgent` service (install twice to confirm idempotency), start/stop and uninstall. | Service installed/removed cleanly; second install is a no-op update; event-log source registered. | |
| LT-005 | Server 2022 | ACL verification: confirm the data/program/work/log dirs grant only SYSTEM + Administrators, inheritance disabled, and `restrict.Verify*` passes. | `icacls` on each dir shows only SYSTEM/Administrators and no inherited flags; `restrict.Verify*` returns no error. | |
| LT-006 | Server 2022 | ACL verification: confirm the config file is restricted to SYSTEM + Administrators (non-inherited). | `icacls <config>` shows only SYSTEM/Administrators; the agent can still read it as SYSTEM. | |
| LT-007 | Server 2019 | Certificate creation: the certstore generates an RSA cert with Client Auth + Server Auth EKUs and a non-exportable private key. | `certutil -store` shows the cert, Client/Server Auth EKUs, and `PrivateKeyExportable=False`. | |
| LT-008 | Server 2022 | mTLS handshake: the agent presents the client cert to the pull server and the server accepts it. | Server logs the handshake with the enrolled thumbprint and no TLS alert. | |
| LT-009 | Server 2022 | Registration as a new node: the agent registers with the pull server and the node appears in the console. | Node appears with an approved/active status; the registration key is never logged. | |
| LT-010 | Server 2016 | Re-registration: a duplicate/attempted re-registration is denied (deny mode). | Server refuses the duplicate registration; the agent stays in a retry/denied state. | |
| LT-011 | Server 2019 | Re-registration: a previously-approved node re-registers during the approval window. | Re-registration accepted within the window without admin action. | |
| LT-012 | Server 2022 | Re-registration: a node re-registers in an approval-required mode. | Server puts the node in pending; the agent waits for approval. | |
| LT-013 | Server 2022 | Pull and apply: the agent pulls a changed configuration and applies it. | The node reaches the desired state and `dsc-agent status` shows a recent successful run. | |
| LT-014 | Server 2016 | Consistency check (ApplyAndMonitor): a drift is detected and reported but not auto-corrected. | Consistency run reports `OutOfDesiredState` and the server receives the report. | |
| LT-015 | Server 2019 | Consistency check (ApplyAndAutoCorrect): a drift is detected and re-applied automatically. | The node returns to the desired state after the consistency run. | |
| LT-016 | Server 2022 | Consistency check (ApplyOnly): the config is applied once and not re-applied on drift (monitoring only). | No auto-correction on drift; only an initial/scheduled apply. | |
| LT-017 | Server 2022 | Reboot required: an applied config requests a reboot and `reboot_if_needed` is true. | The agent triggers a reboot, records a `reboot` run, and resumes/re-applies the pending config. | |
| LT-018 | Server 2022 | Reboot policy refused: `reboot_if_needed` is false. | The agent does not reboot; it records the run and reports without rebooting. | |
| LT-019 | Server 2022 | Module install: a published module is downloaded, checksum-verified, installed (zip-slip guarded) and visible to the LCM. | The module lands under the modules root and the LCM resolves it via `$env:PSModulePath`. | |
| LT-020 | Server 2022 | Report visibility: a completed run report appears in the pull server console/UI. | The run's report (StatusData, AdditionalData, checksum) is visible in the server console. | |
| LT-021 | Server 2019 | LCM neutralisation: the deployment (`install.ps1` or `dsc-agent lcm neutralise`) neutralises the LCM; `dsc-agent uninstall` restores it. Starting or stopping the service changes nothing. | `Get-DscLocalConfigurationManager` shows Push and ApplyOnly after the deployment, and the previous modes after the uninstall; `dsc-agent lcm restore` prints what it cannot restore. | |
| LT-022 | Server 2022 | Proxy not configured: the agent connects to a local IIS pull server directly. | Pull/apply/report complete over the default network path. | |
| LT-023 | Server 2022 | Proxy configured: the agent routes through an explicit proxy and honours the bypass list (`<local>`, `*`). | Traffic traverses the proxy; local IIS is bypassed as configured. | |
| LT-024 | Server 2022 | Quarantined node: a quarantined node's pull is refused and the agent records the failure without crashing. | The agent logs the refusal, keeps retrying on schedule, and `dsc-agent status` shows the failed run. | |
| LT-025 | Server 2016 | Gated node: an approval-gated node that is not yet approved does not apply configurations. | The agent waits; nothing is applied until the node is approved. | |
| LT-026 | Server 2022 | Offline server: the pull server is unavailable during a run. | The agent times out cleanly, records a failed run, and continues on the next cycle without a crash. | |
| LT-027 | Server 2022 | Certificate rotation: the server solicits a rotation (`DSC-certificateRotation: True`). | The agent posts `RotationInformation` and the new certificate is accepted for mTLS. | |
| LT-028 | Server 2022 | No listening socket: the agent service is running, enrolled, during and between runs. | `Get-NetTCPConnection -State Listen -OwningProcess <pid>` and `Get-NetUDPEndpoint -OwningProcess <pid>` list nothing. | |
| LT-029 | Server 2022 | One reboot: a configuration asks for one reboot, `reboot_if_needed = true`, `ContinueConfiguration`. | Event 1300, restart after 30 s, event 1301, the stored MOF is applied again before the first refresh, then `Success` without `RebootRequested`. | |
| LT-030 | Server 2019 | Two reboots: the configuration asks for a second reboot after the first one. | Two restarts, then `Success`; `reboot_count` is back to 0 in `state.json`. | |
| LT-031 | Server 2022 | Reboot refused by policy: `reboot_if_needed = false`, then an administrator restarts the machine. | No restart by the agent; `RebootRequested` in every report until the restart; the configuration is applied again after it. | |
| LT-032 | Server 2016 | Server unreachable after the reboot. | The stored MOF is applied without the server; the kept report is sent once the server is back. | |
| LT-033 | Server 2022 | Switch: bind the node to another configuration on the server, wait for a refresh, then bind it back. | The new configuration is applied, `dsc-agent status` shows its name, and events 1203 and 1200 have the name and the checksum of both the new and the previous one. | |

> WP12 adds the full matrix. Each row is a single scenario+version combination;
> the maintainer records a per-row outcome (or an explicit "not tested") so the
> supported-version matrix can be completed.
