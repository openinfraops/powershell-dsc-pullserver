# Nodes

The Nodes page lists enrolled DSC nodes and provides search, status and tag filters. Administrators can add nodes, export the list, inspect node details, and manage nodes in the trash. Certificate age and communication status are visible in the list.

![Node list with status and certificate information, filters, trash, and CSV export](../img/dsc_console_nodes_view.png)

## Maintenance of a node

Put a node in maintenance when somebody works on it, or when it must not change for a while. On the
page of the node, press **Enter maintenance** and give a reason. Only an administrator can do it, and
it is audited.

**The node keeps the version of its configuration that it runs. It never gets a new one, and the
server goes on answering it.**

| | While the node is in maintenance |
|---|---|
| "Is there something new?" (`GetDscAction`) | The answer is always "nothing changed" |
| It asks for its MOF (`ConfigurationContent`) | It gets the version that it already runs, even when a newer one is published (2.0.1). `403` when that version is not known: the node never applied one, or it was purged from the history |
| It asks for a module (`ModuleContent`) | The module is served: the version that the node keeps may need it again |
| It sends a report (`SendReport`) | The report is recorded as usual, and an error is still shown on the Errors page |
| Compilation | It goes on. The new version waits on the server, and is not served |
| Deployment rings | The node does not count in the progress nor in the failures of its ring, so the next rings do not wait for it |
| Deployment status | **Maintenance** |

**To know**

- **A MOF that the node already downloaded is applied.** The server cannot take it back. Maintenance
  does not stop the LCM either: the node goes on checking, and correcting if its LCM is set to do
  so, the configuration that it runs.
- **A ring where every node is in maintenance is empty.** The rings that depend on it are closed,
  unless their policy says otherwise (`empty_dependency`).
- **Manual approval:** when a node in maintenance is late, its ring still waits for an approval,
  because the node will get the new version when it comes back.
- **At the end**, press **Exit maintenance**. At its next contact, the node gets the published
  version, as soon as its ring is open. It counts in its ring again.

See also [Progressive rollout](../dscpull/rollout.md).
