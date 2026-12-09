<#
.SYNOPSIS
    NetGuard - Open-source nastroj na bezpecnostny audit siete a procesov vo Windows.
.EXAMPLE
    .\src\NetGuard.ps1 -Mode audit
    .\src\NetGuard.ps1 -Mode connections
    .\src\NetGuard.ps1 -Mode listeners
    .\src\NetGuard.ps1 -Mode wifi
    .\src\NetGuard.ps1 -Mode dns
    .\src\NetGuard.ps1 -Mode export
#>

param(
    [Parameter(Position = 0)]
    [ValidateSet("audit", "connections", "listeners", "wifi", "dns", "export")]
    [string]$Mode = "audit"
)

function Get-NetworkAudit {
    $connections = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Where-Object { $_.RemoteAddress -notmatch "^(127\.|::1|0\.0\.0\.0)" }

    $results = foreach ($conn in $connections) {
        $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
        $path = $null
        $sigStatus = "Unknown"
        $risk = "LOW"

        if ($proc) {
            try { $path = $proc.Path } catch {}
        }

        if ($path -and (Test-Path $path)) {
            $sig = Get-AuthenticodeSignature -FilePath $path -ErrorAction SilentlyContinue
            $sigStatus = if ($sig) { $sig.Status.ToString() } else { "Unsigned" }

            if ($sigStatus -ne "Valid") {
                $risk = "MEDIUM"
            }
            if ($path -match "\\Temp\\|\\AppData\\Local\\Temp\\" -and $sigStatus -ne "Valid") {
                $risk = "HIGH"
            }
        }

        [PSCustomObject]@{
            Risk          = $risk
            Process       = if ($proc) { $proc.ProcessName } else { "PID:$($conn.OwningProcess)" }
            PID           = $conn.OwningProcess
            RemoteAddress = "$($conn.RemoteAddress):$($conn.RemotePort)"
            Signature     = $sigStatus
            Executable    = if ($path) { $path } else { "System / Protected" }
        }
    }

    return $results | Sort-Object @{E={
        switch ($_.Risk) { "HIGH" { 1 } "MEDIUM" { 2 } default { 3 } }
    }}, Process
}

function Get-ListeningPorts {
    $procs = @{}
    Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }

    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Sort-Object LocalPort |
        Select-Object LocalAddress, LocalPort, @{N="PID";E={$_.OwningProcess}}, @{N="Process";E={$procs[[int]$_.OwningProcess]}}
}

function Get-WifiSecurity {
    $raw = netsh wlan show interfaces 2>$null
    if (-not $raw -or ($raw -match "There is no wireless interface")) {
        return [PSCustomObject]@{ Status = "No Wi-Fi adapter active" }
    }

    $ssidLine   = ($raw | Select-String "^\s*SSID\s*:" | Select-Object -First 1).Line
    $authLine   = ($raw | Select-String "Authentication" | Select-Object -First 1).Line
    $cipherLine = ($raw | Select-String "Cipher" | Select-Object -First 1).Line
    $signalLine = ($raw | Select-String "Signal" | Select-Object -First 1).Line

    $ssid   = if ($ssidLine)   { ($ssidLine -replace "^[^:]+:\s*", "").Trim() } else { "N/A" }
    $auth   = if ($authLine)   { ($authLine -replace "^[^:]+:\s*", "").Trim() } else { "N/A" }
    $cipher = if ($cipherLine) { (($cipherLine -replace "^[^:]+:\s*", "") -replace "[\[\]]", "").Trim() } else { "N/A" }
    if ($cipher -eq "04") { $cipher = "CCMP (AES)" }
    $signal = if ($signalLine) { ($signalLine -replace "^[^:]+:\s*", "").Trim() } else { "N/A" }

    $securityNote = if ($auth -match "Open|WEP|WPA-Personal") {
        if ($auth -match "Open|WEP") { "WARNING: Nebezpecne alebo nezasifrovane pripojenie!" }
        else { "OK: Standardne sifrovanie ($auth)" }
    } else {
        "OK: Moderne sifrovanie ($auth)"
    }

    [PSCustomObject]@{
        SSID           = $ssid
        Authentication = $auth
        Cipher         = $cipher
        Signal         = $signal
        Assessment     = $securityNote
    }
}

function Get-DnsAudit {
    $dnsServers = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.ServerAddresses.Count -gt 0 }

    $knownPublic = @("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112")
    $rows = foreach ($d in $dnsServers) {
        foreach ($ip in $d.ServerAddresses) {
            $isPrivate = ($ip -match "^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)")
            $isPublic  = ($knownPublic -contains $ip)
            $status    = if ($isPrivate) { "LOCAL_ROUTER" } elseif ($isPublic) { "TRUSTED_PUBLIC" } else { "CUSTOM_ISP_OR_OTHER" }

            [PSCustomObject]@{
                Interface = $d.InterfaceAlias
                DNSServer = $ip
                Type      = $status
            }
        }
    }

    $test = Resolve-DnsName -Name "example.com" -ErrorAction SilentlyContinue | Select-Object -First 1
    return [PSCustomObject]@{
        Servers         = $rows
        ResolutionWorks = [bool]$test
        ResolvedIP      = if ($test) { $test.IPAddress } else { "FAILED" }
    }
}

switch ($Mode) {
    "connections" {
        Get-NetworkAudit | Format-Table Risk, Process, PID, RemoteAddress, Signature -AutoSize
    }
    "listeners" {
        Get-ListeningPorts | Format-Table LocalAddress, LocalPort, PID, Process -AutoSize
    }
    "wifi" {
        Get-WifiSecurity | Format-List
    }
    "dns" {
        $dns = Get-DnsAudit
        $dns.Servers | Format-Table Interface, DNSServer, Type -AutoSize
        [PSCustomObject]@{ ResolutionWorks = $dns.ResolutionWorks; ResolvedIP = $dns.ResolvedIP } | Format-List
    }
    "audit" {
        Write-Output "=== NETGUARD SECURITY AUDIT ($(Get-Date -Format 'yyyy-MM-dd HH:mm')) ==="
        Get-WifiSecurity | Format-List
        $dns = Get-DnsAudit
        Write-Output "DNS Resolution OK: $($dns.ResolutionWorks) ($($dns.ResolvedIP))"
        $audit = Get-NetworkAudit
        $highCount = ($audit | Where-Object { $_.Risk -eq "HIGH" }).Count
        $medCount  = ($audit | Where-Object { $_.Risk -eq "MEDIUM" }).Count
        Write-Output "Aktivne externe spojenia: $($audit.Count) | Vysoke riziko: $highCount | Stredne riziko: $medCount`n"
        $audit | Format-Table Risk, Process, RemoteAddress, Signature, Executable -AutoSize
    }
    "export" {
        $reportFile = "NetGuard_Report_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
        Get-NetworkAudit | Export-Csv -Path $reportFile -NoTypeInformation -Encoding UTF8
        Write-Output "Report ulozeny do: $((Resolve-Path $reportFile).Path)"
    }
}
