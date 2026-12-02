# Errors

The Errors page groups recurring DSC report errors by fingerprint so operators can review repeated failures across nodes. The list can be filtered by status, category, minimum affected-node count, and first-seen date. Each row shows the category, sample message, triage status, affected-node count, detection trend, and first/last-seen timestamps.

![DSC errors page with filters and grouped errors](../img/dsc_console_error_groups.png)

Selecting a group opens its details, including the fingerprint, resource type, detection state, first configuration version, sample message, triage note, affected nodes, and status actions. The available status values are `open`, `known`, and `resolved`.

![Error group detail with triage note and status actions](../img/dsc_console_error_group_example.png)

Error detection is configured in the `dsc_pullserver` section. See [Error detection](../dscpull/configuration.md#error-detection) for classification and detection rules, and the [API v1 reference](../APIv1.md#error-groups) for the corresponding endpoints.