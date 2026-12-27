# DSC configuration examples

Ready-to-use files are in [`doc/example/dsc/`](../example/dsc). Replace the names (`contoso.com`, `WEB01`, `fileserver`) with yours.

| You want to | File |
| --- | --- |
| Connect a node to the server | [`doc/example/dsc/lcm/PullNode.ps1`](../example/dsc/lcm/PullNode.ps1) |
| Connect a node that has its own certificate | [`doc/example/dsc/lcm/PullNodeWithCertificate.ps1`](../example/dsc/lcm/PullNodeWithCertificate.ps1) |
| Publish one configuration by hand | [`doc/example/dsc/simple/WebServer.ps1`](../example/dsc/simple/WebServer.ps1) |
| Manage a fleet from Git | [`doc/example/dsc/repository/`](../example/dsc/repository) |
| Install software with an external module (cChoco) | [`doc/example/dsc/packages/`](../example/dsc/packages) |
| Install an MSI | [`doc/example/dsc/msi/`](../example/dsc/msi) |
| Install a Windows update in an emergency | [`doc/example/dsc/windows-update/`](../example/dsc/windows-update) |

> **What was tested.** `WebServer.ps1` and the examples for the repository (layers, cChoco, MSI, Windows update) were compiled with PowerShell 7.1 on Linux, with the compiler script of this project for the repository. The `File` and `Package` resources were stand-ins there, and the logic of the Windows update was run with simulated commands. Nothing was applied to a Windows node, and the two `lcm` scripts were not run: try them on a test node first.

## 1. Connect a node

On the node, in Windows PowerShell 5.1, as Administrator:

```powershell
. .\PullNode.ps1
PullNode -ServerUrl 'https://dsc.contoso.com:8484/PSDSCPullServer.svc' -OutputPath C:\Temp\PullNode
Set-DscLocalConfigurationManager -Path C:\Temp\PullNode -Verbose
Remove-Item C:\Temp\PullNode -Recurse
```

The node must trust the certificate of the server. It then appears on the Nodes page. Without a tag it stays in [quarantine](rollout.md#3-quarantine) when this is enabled: add a tag to release it.

## 2. One configuration, by hand

Good for a first test, without a Git repository:

```powershell
. .\WebServer.ps1
WebServer -OutputPath .\out
```

Upload `out\WEB01.mof` on the Configurations page. The name of the file is the name of the configuration, and a node that registers as `WEB01` is linked to it. For a node that is already registered under another name, link the configuration on its page.

## 3. A fleet, from Git

[`doc/example/dsc/repository/`](../example/dsc/repository) describes servers by layers. The tags of a node choose its layers, and the server compiles one MOF per node.

```
definitions/
├── os/WindowsServer2022.psd1      tag OS = WindowsServer2022
├── environnement/prod.psd1        tag Environnement = prod
├── environnement/rec.psd1         tag Environnement = rec
├── hostgroup/web.psd1             tag Hostgroup = web
├── application/intranet.psd1      tag Application = intranet
└── node/WEB01.psd1                the node WEB01 only
configurations/
└── Baseline.psm1                  turns the merged layers into DSC resources
```

The layers are read in this order, and the last one wins for an entry of the same `Name`. Here, `WindowsServer2022.psd1` stops the print spooler everywhere, and `WEB01.psd1` keeps it running on `WEB01`:

| Entry | WEB01 (`prod`) | WEB02 (`rec`) |
| --- | --- | --- |
| Telnet client, SMB1 | absent | absent |
| Print spooler | **running** | disabled |
| IIS and its console | present | present |
| TLS 1.0 for the server side | off | off |
| `APP_ENVIRONMENT` | `prod` | `rec` |
| `C:\inetpub\intranet` | copied | copied |

To use it:

1. Copy the content of `doc/example/dsc/repository` to a Git repository of your own, and add the compiler script as `scripts/Compile-Configurations.ps1` (from [`powershell/DSCConfigurationRepo/scripts`](../../powershell/DSCConfigurationRepo/scripts/Compile-Configurations.ps1)).
2. Set the repository on the Scheduler page. See [Configuration repository](configuration-repo.md#settings).
3. Give each node its tags: `OS`, `Environnement`, `Hostgroup`, `Application`.
4. Run the synchronisation and read its log: a node that fails to compile is only a warning.

**Add a resource type.** Add a block to `Baseline.psm1`, for example for `baseline::Group`, then use `'baseline::Group' = @( @{ Name = '...' } )` in any layer. For a resource that does not come with Windows, see [section 4](#4-software-with-an-external-module).

## 4. Software, with an external module

[`doc/example/dsc/packages/`](../example/dsc/packages) adds Chocolatey packages to the repository of section 3, with the module [cChoco](https://www.powershellgallery.com/packages/cChoco). A module that does not come with Windows is needed in **two places**: on the pull server to compile, and on the Modules page for the nodes.

1. On the pull server, install it for every user, in the PowerShell that compiles (`pwsh` by default):

   ```powershell
   Install-Module cChoco -RequiredVersion 2.6.0.0 -Scope AllUsers
   ```
2. Download the same version as a package, then upload `cChoco.2.6.0.nupkg` on the Modules page:

   ```powershell
   Invoke-WebRequest https://www.powershellgallery.com/api/v2/package/cChoco/2.6.0.0 -OutFile cChoco.2.6.0.nupkg
   ```
3. Copy the two folders of `doc/example/dsc/packages` over your repository, and set your own source in `definitions/hostgroup/tools.psd1`.
4. Add the value `tools` to the tag `Hostgroup` of the nodes concerned. `web` and `tools` can be used together.

> **Do step 1 before you push.** The compiler loads every `.psm1` for every node: without the module on the server, **no node compiles**, even those that install nothing.

- The version is written in `Packages.psm1`. To change it, install and upload the new one first, then change the file.
- Give a `Version` to a package that matters: without it, `prod` can install a newer one than `rec` validated.
- Chocolatey itself is downloaded from chocolatey.org, unless you set `ChocoInstallScriptUrl` to a copy on your network.

The same steps apply to any other module.

## 5. An MSI

[`doc/example/dsc/msi/`](../example/dsc/msi) uses the `Package` resource, which comes with Windows: no module to install.

1. Copy the MSI to a share. The node reads it with its **computer account**: give read access to `Domain Computers`, or to a group of computers.
2. Find the product code. Install the MSI on a test machine, then:

   ```powershell
   Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* |
       Where-Object PSChildName -like '{*}' | Select-Object DisplayName, DisplayVersion, PSChildName
   ```
3. Copy the two folders of the example over your repository, then set the name, the code and the path in `definitions/hostgroup/monitoring.psd1`.
4. Give the tag `Hostgroup` = `monitoring` to the nodes concerned.

**To update it**, change `Path` and `ProductId` together: the code changes with each version. With the old code, the node believes that the package is missing and installs again. **To remove it**, set `Ensure = 'Absent'` and keep the MSI on the share.

## 6. A Windows update in an emergency

For a critical fix that cannot wait for WSUS or your usual tool. [`doc/example/dsc/windows-update/`](../example/dsc/windows-update) installs one cumulative update (`.msu`) and asks for a reboot.

1. Download the `.msu` from the [Microsoft Update Catalog](https://www.catalog.update.microsoft.com), copy it to the share (same access as for an MSI), and compute its hash with `Get-FileHash`. The node refuses a file that has another hash.
2. Read the version that the update gives on its KB page, for example `20348.2402`: the build, then the revision.
3. Copy `configurations/WindowsUpdates.psm1` to your repository, and add this to `definitions/os/WindowsServer2022.psd1`:

   ```powershell
   'updates::Cumulative' = @(
       @{
           Name     = 'KB0000000'
           Build    = 20348
           Revision = 2402
           Path     = '\\fileserver\deploy\updates\windows10.0-kb0000000-x64.msu'
           Sha256   = '<hash of the file>'
       }
   )
   ```
4. Push **this change alone**, then run the synchronisation by hand on the Scheduler page.
5. On a node of `rec`, run `Update-DscConfiguration -Wait -Verbose`, reboot it, and check its version with `winver`. The other nodes take the update at their next request, within 30 minutes with the settings of section 1.
6. `prod` receives it once `rec` has validated it. If it cannot wait, [force the ring](rollout.md#6-controls): this releases everything that the current version contains, which is why step 4 pushes nothing else.

Before you use it:

- **The fix is active only after the reboot.** With `RebootNodeIfNeeded = $false`, nothing reboots by itself: plan it, and follow the nodes marked "reboot pending" in the console. A node can count as validated in its ring before its reboot. A node that waits for more than an hour can also be shown in a reboot loop: here, it only waits.
- **A reboot that was already pending comes first.** The update is installed after it.
- The node compares the revision, not the KB number. A later cumulative update is therefore accepted, and you can leave the entry in place.
- An update for another version of Windows is ignored. Add one entry in the `os` file of each version.
- **Windows Server 2025** can need several `.msu` files (checkpoint updates). Install them with DISM, as [Microsoft explains](https://learn.microsoft.com/windows/deployment/update/catalog-checkpoint-cumulative-updates), not with this example.
- This does not replace WSUS: it knows only the update you give it.

## 7. A password in a configuration

Never commit a password in plain text. It is encrypted twice: in Git for the server, then in the MOF for the node.

1. Once, on the server: `.\DSC-Admin-Console.exe init-secret-key`, then report the two values it prints in `config.json`.
2. Encrypt the password with the public certificate:

   ```powershell
   Import-Module .\powershell\DSCPullServer\DSCPullServer.psd1
   Convert-DSCPassword -Value (Read-Host 'Password') -PublicKeyPath .\dsc-secret-encryption.cer
   ```
3. In `definitions/application/intranet.psd1`, add `Username` and paste the result as `Password`.
4. Connect the node with `PullNodeWithCertificate.ps1`.

If the certificate of the node cannot encrypt, the compiler **removes** `Username` and `Password` and still publishes the MOF: the copy is then tried without an account. Look for `credentials will be ignored` in the log. The requirements are in [Credential encryption](configuration-repo.md#credential-encryption-per-node-certificate).

## 8. The same version in `rec`, then in `prod`

The `Environnement` tag can also place the nodes in their [rings](rollout.md#11-setting-up-three-rings-example):

1. Create the groups `rec` and `prod`, with a rule on the tag `Environnement` for each.
2. Make `prod` depend on `rec`.
3. Turn on the deployment by group.

A commit is then compiled for every node, and `prod` receives it once `rec` has validated it.

## Good to know

- **"Resource not found" with PowerShell 7.** Since version 7.2, its DSC module [comes without the resources](https://learn.microsoft.com/powershell/dsc/reference/resources/windows/packageresource?view=dsc-1.1) such as `Package`, `Service` or `Registry`. If the log of the synchronisation shows this error, set the PowerShell executable to `powershell.exe` on the Scheduler page.
- **PowerShell 7 can write the properties of a resource in another order at each compilation** (seen with 7.1 and version 2.0.5 of the DSC module). The server then sees a new version for every node at each new commit, even for the nodes that the commit does not change, and the rings validate it again.
- Keep the resources in a fixed order in your own module, as `Baseline.psm1` does with `Sort-Object`.
- Test a change on your workstation before the push:

  ```powershell
  '{"nodes":[{"node_name":"WEB01","tags":{"OS":["WindowsServer2022"],"Hostgroup":["web"]}}]}' | Set-Content context.json
  .\scripts\Compile-Configurations.ps1 -SourcePath . -OutputPath .\out -NodeContextPath .\context.json
  ```
