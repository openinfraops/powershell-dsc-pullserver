# Real install, update and uninstall of a service, on Windows and as an administrator.
# The service is never started: its executable is any Windows program. The scripts are
# written for Windows PowerShell 5.1, so they run in powershell.exe.

BeforeAll {
    $script:Scripts = Split-Path -Parent $PSScriptRoot

    function New-TestInstall {
        $id = [guid]::NewGuid().ToString("N").Substring(0, 8)
        $root = Join-Path $env:TEMP "dsc-svc-$id"
        $t = @{
            Service  = "DSC-Test-$id"
            Source   = Join-Path $root "source"
            Install  = Join-Path $root "installed"
            Registry = "HKLM:\SOFTWARE\go-dsc-pull-test-$id"
        }
        New-Item -ItemType Directory -Path (Join-Path $t.Source "scripts") -Force | Out-Null
        Copy-Item "$env:SystemRoot\System32\where.exe" (Join-Path $t.Source "DSC-Admin-Console.exe")
        '{"database":{"driver":"sqlite","name":"dsc.db"}}' | Set-Content (Join-Path $t.Source "config.json")
        return $t
    }
    function Invoke-Ops([string]$Name, [string[]]$Arguments) {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $script:Scripts $Name) @Arguments 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw "$Name failed ($LASTEXITCODE): $out" }
        return $out
    }
    function Install-Test($t) {
        Invoke-Ops "install-windows.ps1" @("-SourcePath", $t.Source, "-InstallPath", $t.Install, "-ServiceName", $t.Service, "-DisplayName", $t.Service, "-RegistryKeyPath", $t.Registry, "-CreateService")
    }
    function Update-Test($t) {
        Invoke-Ops "update-windows.ps1" @("-SourcePath", $t.Source, "-InstallPath", $t.Install, "-ServiceName", $t.Service, "-RegistryKeyPath", $t.Registry, "-NoServiceRestart")
    }
    function Uninstall-Test($t, [string[]]$More = @()) {
        Invoke-Ops "uninstall-windows.ps1" (@("-InstallPath", $t.Install, "-ServiceName", $t.Service, "-RegistryKeyPath", $t.Registry, "-Force") + $More)
    }
    function Get-ServiceKey($t) { Get-Item "HKLM:\SYSTEM\CurrentControlSet\Services\$($t.Service)" }
    function Get-Rules([string]$Path, [string]$Account) {
        @((Get-Acl -LiteralPath $Path).Access | Where-Object { $_.IdentityReference.Value -eq $Account })
    }
    function Get-Backups { @(Get-ChildItem (Join-Path $env:ProgramData "go-dsc-pull") -Directory -Filter "database-*" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }
}

Describe "Windows service scripts" -Skip:(-not $IsWindows) {
    BeforeEach {
        $t = New-TestInstall
        $before = Get-Backups
    }
    AfterEach {
        & sc.exe delete $t.Service | Out-Null
        Remove-Item (Split-Path -Parent $t.Install), $t.Registry -Recurse -Force -ErrorAction SilentlyContinue
        Get-Backups | Where-Object { $_ -notin $before } | ForEach-Object { Remove-Item $_ -Recurse -Force }
    }

    It "asks Windows to restart a new service" {
        Install-Test $t
        (& sc.exe qfailure $t.Service | Out-String) | Should -Match "RESTART"
        (Get-ServiceKey $t).GetValue("FailureActionsOnNonCrashFailures") | Should -Be 1
    }

    It "adds the restart at an update, and keeps the settings of the administrator" {
        Install-Test $t
        Remove-ItemProperty (Get-ServiceKey $t).PSPath -Name FailureActions
        Update-Test $t
        (Get-ServiceKey $t).GetValue("FailureActions") | Should -Not -BeNullOrEmpty

        & sc.exe failure $t.Service reset= 60 actions= restart/5000 | Out-Null
        $own = (Get-ServiceKey $t).GetValue("FailureActions") -join ","
        Update-Test $t
        ((Get-ServiceKey $t).GetValue("FailureActions") -join ",") | Should -Be $own
    }

    It "lets the service account read the installation, not write it" {
        Install-Test $t
        $account = "NT AUTHORITY\LOCAL SERVICE"
        & sc.exe config $t.Service obj= "NT AUTHORITY\LocalService" | Out-Null
        $LASTEXITCODE | Should -Be 0
        Update-Test $t
        foreach ($path in @($t.Install, (Join-Path $t.Install "DSC-Admin-Console.exe"), (Join-Path $t.Install "config.json"), (Join-Path $t.Install "scripts"))) {
            $rules = Get-Rules $path $account
            $rules.Count | Should -Be 1 -Because $path
            $rules[0].FileSystemRights | Should -Be "ReadAndExecute, Synchronize" -Because $path
        }
        Get-Rules (Join-Path $t.Install "config.json") "BUILTIN\Users" | Should -BeNullOrEmpty
    }

    It "saves the database before it deletes the installation" {
        Install-Test $t
        "data" | Set-Content (Join-Path $t.Install "dsc.db")
        "last changes" | Set-Content (Join-Path $t.Install "dsc.db-wal")
        Uninstall-Test $t
        Test-Path $t.Install | Should -BeFalse
        Get-Service $t.Service -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        $new = @(Get-Backups | Where-Object { $_ -notin $before })
        $new.Count | Should -Be 1
        Get-Content (Join-Path $new[0] "dsc.db") | Should -Be "data"
        Get-Content (Join-Path $new[0] "dsc.db-wal") | Should -Be "last changes"
        Get-Rules (Join-Path $new[0] "dsc.db") "BUILTIN\Users" | Should -BeNullOrEmpty
    }

    It "keeps the configuration for the administrators only, and finishes" {
        $folder = Join-Path $env:ProgramData "go-dsc-pull"
        $kept = Join-Path $folder "config.json"
        $existed = Test-Path $folder
        if (Test-Path $kept) { throw "$kept exists already" }
        try {
            Install-Test $t
            Uninstall-Test $t @("-KeepConfig", "-BackupOperator", "NT AUTHORITY\LOCAL SERVICE")
            Test-Path $t.Install | Should -BeFalse
            Test-Path $t.Registry | Should -BeFalse
            (Get-Content -Raw $kept | ConvertFrom-Json).database.name | Should -Be "dsc.db"
            foreach ($path in @($folder, $kept)) {
                $acl = Get-Acl -LiteralPath $path
                $acl.AreAccessRulesProtected | Should -BeTrue -Because $path
                $accounts = @($acl.Access | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
                $accounts | Should -Be @("BUILTIN\Administrators", "NT AUTHORITY\LOCAL SERVICE", "NT AUTHORITY\SYSTEM") -Because $path
                (Get-Rules $path "NT AUTHORITY\LOCAL SERVICE")[0].FileSystemRights | Should -Be "ReadAndExecute, Synchronize" -Because $path
            }
        } finally {
            Remove-Item $kept -Force -ErrorAction SilentlyContinue
            if (-not $existed) { Remove-Item $folder -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }

    It "saves every .db file when the configuration cannot be read" {
        Install-Test $t
        "not json" | Set-Content (Join-Path $t.Install "config.json")
        "data" | Set-Content (Join-Path $t.Install "other.db")
        Uninstall-Test $t
        $new = @(Get-Backups | Where-Object { $_ -notin $before })
        $new.Count | Should -Be 1
        Test-Path (Join-Path $new[0] "other.db") | Should -BeTrue
    }

    It "makes no copy when it is told not to, or when the database is elsewhere" {
        Install-Test $t
        "data" | Set-Content (Join-Path $t.Install "dsc.db")
        Uninstall-Test $t @("-DeleteDatabase")
        @(Get-Backups | Where-Object { $_ -notin $before }).Count | Should -Be 0

        $elsewhere = Join-Path (Split-Path -Parent $t.Install) "data.db"
        "data" | Set-Content $elsewhere
        @{ database = @{ driver = "sqlite"; name = $elsewhere } } | ConvertTo-Json | Set-Content (Join-Path $t.Source "config.json")
        Install-Test $t
        Uninstall-Test $t
        @(Get-Backups | Where-Object { $_ -notin $before }).Count | Should -Be 0
        Test-Path $elsewhere | Should -BeTrue
    }
}
