# MOF Configurations

This page explains how to manage MOF configuration files in the web interface.

## Features
- Upload, list, and delete MOF files for UI, API and PowerShell module.
- MOF files are versioned: each update creates a new version, allowing  historical tracking (rollback support will be improved in future releases).
- **Creating, updating and deleting configuration models are restricted to administrators** (`admin` role). Regular (authenticated) users can still **list**, view, and have configurations **served/applied** to nodes — access and use are granted by role.
- It is not possible to delete a MOF file that a node uses: the node is assigned to it, or still runs this version, even an old one (2.0.1). The automatic cleanup of the old versions keeps it too.
- Each time a MOF file is used/applied by a node, its "last usage" date is updated. The date is precise to one hour. This allows administrators to track which configurations are actively in use and when they were last applied.

The list shows uploaded configurations and provides access to details and deletion actions:

![Configuration list with upload, details, and delete actions](../img/dsc_console_configurations.png)

The details page provides version history, comparison and revert controls, linked nodes, and module information:

![Configuration details with version history and linked nodes](../img/dsc_console_configuration_details.png)

Deleting a configuration that is still assigned to a node is blocked:

![Deletion blocked because the configuration is in use](../img/configuration_deletion_prevention.png)

## Storage
- MOF files are stored as BLOBs (binary large objects) in the database for reliability and traceability.

- **Microsoft recommends a maximum MOF file size of 1 MB** for optimal performance and compatibility with DSC agents.