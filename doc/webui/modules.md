# Resource Modules

This page describes how to manage resource modules in the web interface.

## Upload Options
- Upload a `.nupkg` (NuGet package)
- Upload or generate a `.zip` file

The resource list displays module names, versions, checksums, and upload dates. Administrators can upload or remove modules from this page.

![Resource module list with versions, checksums, and upload dates](../img/dsc_console_resources_view.png)

An earlier interface view of the same module list is also available:

![Earlier resource module list layout](../img/ressource_modules.jpg)

## Architecture Constraints
- Modules must follow the DSC structure (manifest, scripts, resources)

## Storage
- Modules are stored in the database as BLOBs.