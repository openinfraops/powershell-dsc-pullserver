# DSC Pull Server

A secure, versioned DSC Pull Server with a modern web interface, written in Go.

[![Latest release](https://img.shields.io/github/v/release/openinfraops/powershell-dsc-pullserver?label=Latest%20release)](https://github.com/openinfraops/powershell-dsc-pullserver/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/openinfraops/powershell-dsc-pullserver/v2.svg)](https://pkg.go.dev/github.com/openinfraops/powershell-dsc-pullserver/v2)
[![License](https://img.shields.io/github/license/openinfraops/powershell-dsc-pullserver)](LICENSE)

## Purpose

Centralized management of DSC configurations, modules, users, and reports, with advanced access controls and a user-friendly web UI. It implements the [MS-DSCPM] pull-server protocol for Windows DSC nodes (LCM) and exposes a REST API plus a PowerShell module for remote management.

![DSC Pull Server home page showing server status and managed resources](doc/img/dsc_console_home_page.png)

## Documentation

Detailed documentation is organized into two main sections:

- [WEB UI Interface](doc/webui/README.md)
- [DSC Pull Server](doc/dscpull/README.md)

The full [documentation index](doc/README.md) lists every reference page, section index and release note.

## How it works

![The administrators and the Git repository feed the server, and the Windows nodes pull from it](doc/img/diagrams/overview.png)

- [From a Git commit to the nodes](doc/dscpull/configuration-repo.md#compiler-contract)
- [What a node receives when it asks](doc/dscpull/rollout.md#7-how-the-decision-reaches-the-node)
- [Deployment rings](doc/dscpull/rollout.md#1-what-it-does)
- [What happens when a node registers](doc/dscpull/registration.md#registration-process)
- [DSC configuration examples](doc/dscpull/dsc-examples.md)
- [Renew the certificate of a node](doc/dscpull/security.md#renew-the-certificate-of-a-persistent-node)

## Integrations

The REST API under `/api/v1/` is consumed by third-party tools for automation and monitoring. See [Integrations](doc/Integrations.md) for the **API compatibility matrix**, the **API versioning & breaking-changes policy**, and the **minimal role a Terraform API token must hold**.

- [Terraform / OpenTofu provider `dscpull`](https://github.com/openinfraops/terraform-provider-dscpull) — declarative provisioning of DSC Pull Server nodes.
- [Zabbix template](doc/Integrations.md#zabbix-template).

> **API stability.** The API is versioned by its URL prefix (`/api/v1/`). Breaking changes must be recorded in the release note's `API changes` section — see the [release-notes template](doc/release-notes-template.md) — and coordinated with the Terraform provider. A default that puts the server at risk can change sooner: see the [security exception](doc/Integrations.md#api-versioning--breaking-changes).

## Roadmap

The planned direction of the project — the delivered releases and the roadmap for what is coming next — is documented in [ROADMAP.md](ROADMAP.md). The [release notes](doc/README.md#release-notes) give the changes of each version, the steps of the upgrade and the known issues.

## Quick Navigation

- [Installation](doc/installation.md)
- [Configuration reference](doc/Configuration.md) (exhaustive, all sections)
- [Forwarding logs to a syslog server](doc/syslog.md) — optional RFC 5424 syslog output (UDP/TCP/TCP+TLS)
- [Log files](doc/logging.md) — combined and per-category log files (`-ui`, `-dsc`, `-scheduler`, `-core`), message prefixes, rotation, and the `disable_category_logs` toggle
- [Audit trail](doc/Audit.md) — audited events, stored fields, retention, access control, gaps
- [Database schema](doc/DatabaseSchema.md)
- [DSC Pull Server configuration guide](doc/dscpull/configuration.md) (focused on `dsc_pullserver` runtime behaviour) 
- [Configuration repository (Git) & Scheduler](doc/dscpull/configuration-repo.md)
- [Node Registration](doc/dscpull/registration.md)
- [Security](doc/dscpull/security.md)
- [Monitoring endpoints (`/health`, `/metrics`)](doc/dscpull/configuration.md#monitoring-endpoints)
- [Report a security vulnerability](SECURITY.md)
- [MS-DSCPM protocol implementation state](doc/dscpull/protocol-implementation.md)
- [API v1 Reference](doc/APIv1.md)
- [SAML Integration](doc/SAML.md)
- [Web Authentication](doc/webui/authentication.md)
- [Resource Modules](doc/webui/modules.md)
- [MOF Configurations](doc/webui/configurations.md)
- [Roles & Access](doc/webui/permissions.md)
- [Storage Modes](doc/webui/storage.md)

## Getting started

The server ships as a single self-contained **Go** executable — no Go runtime is needed on the target host, and the web UI assets (templates and static files) plus the database schema are embedded in the binary, so no companion `web/`, `templates/` or `db/` directories are required. Grab the latest pre-built binary from the [GitHub Releases page](https://github.com/openinfraops/powershell-dsc-pullserver/releases).

To install or update on Windows, use the provided scripts. Run them as Administrator in **Windows PowerShell 5.1** (`powershell.exe`): they do not work in PowerShell 7. See [Install, update and uninstall on Windows](doc/installation.md#install-update-and-uninstall-on-windows).

```powershell
# install from the extracted release folder; -CreateService registers the Windows service
./scripts/install-windows.ps1 -SourcePath <extracted-release-folder> -CreateService

# update an existing installation
./scripts/update-windows.ps1 -SourcePath <new-extracted-release-folder>
```

Then:

- Edit `config.json` (database, SAML, web UI, DSC settings) — use [`examples/config.json`](examples/config.json) as a starting point.
  - `config.json` is resolved **next to the executable**, so it is found regardless of the working directory (important for a Windows service, which the SCM starts in `System32`). Override the location with the `--config <path>` flag (`DSC-Admin-Console.exe --config C:\shared\config.json`) or the `DSC_CONFIG` environment variable; a relative `--config` path is resolved next to the executable too, and an absolute path is used as-is.
  - Optionally enable the [syslog output](doc/syslog.md) to forward application logs and audit events to a centralised server (SIEM, rsyslog, Graylog, Zabbix) in addition to the local file.
- Bootstrap the initial admin account: `DSC-Admin-Console.exe init-bootstrap-admin`.
- See the full [installation guide](doc/installation.md) and [configuration reference](doc/Configuration.md).

To build the binary yourself, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Contributing

Contributions to the code or documentation are welcome. Open an issue for bug reports and ideas; to build, test and open a pull request, see [CONTRIBUTING.md](CONTRIBUTING.md).

All participants are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

### Contributors

Thank you to everyone who has contributed to the project:

- [@Anshieee](https://github.com/Anshieee)
- [@ayamzbalie](https://github.com/ayamzbalie)
- [@kaz004](https://github.com/kaz004)
- [@MohitXCode](https://github.com/MohitXCode)
- [@Phoenix0531-sudo](https://github.com/Phoenix0531-sudo)
- [@sarthakshetty94](https://github.com/sarthakshetty94)

## Security

- [Security model & hardening](doc/dscpull/security.md) — authentication, client-certificate validation, certificate lifecycle, rate limiting, and the [threat model](doc/dscpull/security.md#threat-model).
- [Report a security vulnerability](SECURITY.md) — how to disclose a vulnerability privately (GitHub Security Advisory) and our response timeline.

## License

MIT License
