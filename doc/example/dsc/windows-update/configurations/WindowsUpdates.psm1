# Installs a cumulative Windows update from an .msu file, for an emergency.
# For Windows Server 2016 to 2022. Windows Server 2025 can need several files: see the page
# "DSC configuration examples".
Configuration updates {
    param(
        [Parameter(Mandatory = $true)][string]$NodeName,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Configurations
    )

    Import-DscResource -ModuleName PSDesiredStateConfiguration

    Node $NodeName {
        $items = $Configurations['updates::Cumulative']
        foreach ($key in @($items.Keys | Sort-Object)) {
            $item = $items[$key]
            $build = [string]$item.Build
            $revision = [string]$item.Revision
            $path = [string]$item.Path
            $sha256 = [string]$item.Sha256

            Script $key {
                GetScript  = {
                    $windows = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                    @{ Result = "$($windows.CurrentBuild).$($windows.UBR)" }
                }

                # The revision of Windows is compared, not the KB number: a later cumulative
                # update replaces this one, and the node must stay compliant.
                TestScript = {
                    $windows = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                    if ($windows.CurrentBuild -ne $using:build) {
                        return $true    # another version of Windows: nothing to do
                    }
                    return ([int]$windows.UBR -ge [int]$using:revision)
                }

                SetScript  = {
                    $ErrorActionPreference = 'Stop'

                    # Already installed and waiting, or blocked by an earlier one: the
                    # revision only changes after the reboot.
                    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
                        Write-Verbose 'A reboot is pending: it must be done first.'
                        $global:DSCMachineStatus = 1
                        return
                    }

                    $file = Join-Path $env:windir ('Temp\' + [guid]::NewGuid().ToString('N') + '.msu')
                    try {
                        Copy-Item -LiteralPath $using:path -Destination $file
                        $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
                        if ($hash -ne $using:sha256) {
                            throw "The SHA-256 of the update is $hash, which is not the expected one."
                        }
                        $wusa = Start-Process -FilePath "$env:windir\System32\wusa.exe" -ArgumentList "`"$file`" /quiet /norestart" -Wait -PassThru
                        switch ($wusa.ExitCode) {
                            0       { }
                            3010    { $global:DSCMachineStatus = 1 }    # installed, reboot needed
                            2359302 { $global:DSCMachineStatus = 1 }    # already installed
                            default { throw "wusa.exe failed with the code $($wusa.ExitCode)." }
                        }
                    } finally {
                        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }
    }
}
