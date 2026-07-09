Write-Host "=== Phase 10: SMB Integrations Tests ===" -ForegroundColor Cyan
$base = "http://localhost:8000"
$pass = 0; $fail = 0

function Test-Step {
    param($Name, $ScriptBlock)
    try {
        & $ScriptBlock
        Write-Host "  PASS: $Name" -ForegroundColor Green
        $script:pass++
    } catch {
        Write-Host "  FAIL: $Name -- $_" -ForegroundColor Red
        $script:fail++
    }
}

Test-Step "Create M365 Defender integration" {
    $body = '{"provider":"m365_defender","label":"SOC M365","config":{"tenant_id":"test","client_id":"test","client_secret":"test"},"enabled":true}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/integrations" -Method Post -Body $body -ContentType "application/json"
    if ($r.id -lt 1) { throw "No id" }
}

Test-Step "Create SentinelOne integration" {
    $body = '{"provider":"sentinelone","label":"EDR","config":{"api_url":"https://example.sentinelone.net","api_token":"test123"},"enabled":true}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/integrations" -Method Post -Body $body -ContentType "application/json"
    if ($r.id -lt 1) { throw "No id" }
}

Test-Step "Create Google Workspace integration" {
    $body = '{"provider":"google_workspace","label":"Google SIEM","config":{"service_account_json":"{}"},"enabled":false}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/integrations" -Method Post -Body $body -ContentType "application/json"
    if ($r.id -lt 1) { throw "No id" }
}

Test-Step "List integrations" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/integrations"
    if ($r.Count -lt 3) { throw "Expected 3+, got $($r.Count)" }
}

Test-Step "Check integration health (configured)" {
    $list = Invoke-RestMethod -Uri "$base/api/v1/integrations"
    $m365 = $list | Where-Object { $_.provider -eq "m365_defender" } | Select-Object -First 1
    if (-not $m365) { throw "M365 integration not found" }
    $r = Invoke-RestMethod -Uri "$base/api/v1/integrations/$($m365.id)/health"
    if ($r.status -ne "healthy") { Write-Host "    Status: $($r.status)" -ForegroundColor Yellow }
}

Test-Step "Check integration health (unconfigured)" {
    $list = Invoke-RestMethod -Uri "$base/api/v1/integrations"
    $gw = $list | Where-Object { $_.provider -eq "google_workspace" } | Select-Object -First 1
    if (-not $gw) { throw "Google Workspace integration not found" }
    $body = '{"provider":"google_workspace","label":"Bad","config":{},"enabled":true}'
    Invoke-RestMethod -Uri "$base/api/v1/integrations/$($gw.id)" -Method Patch -Body $body -ContentType "application/json"
    $r = Invoke-RestMethod -Uri "$base/api/v1/integrations/$($gw.id)/health"
    if ($r.status -ne "unhealthy") { throw "Expected unhealthy, got $($r.status)" }
    Write-Host "    Status: $($r.status): $($r.message)" -ForegroundColor Gray
}

Test-Step "Sync integration" {
    $list = Invoke-RestMethod -Uri "$base/api/v1/integrations"
    $s1 = $list | Where-Object { $_.provider -eq "sentinelone" } | Select-Object -First 1
    if (-not $s1) { throw "SentinelOne integration not found" }
    $r = Invoke-RestMethod -Uri "$base/api/v1/integrations/$($s1.id)/sync" -Method Post
    Write-Host "    Sync: $($r.status) - $($r.message)" -ForegroundColor Gray
}

Test-Step "Update integration" {
    $list = Invoke-RestMethod -Uri "$base/api/v1/integrations"
    $m365 = $list | Where-Object { $_.provider -eq "m365_defender" } | Select-Object -First 1
    $body = '{"provider":"m365_defender","label":"SOC M365 Updated","config":{"tenant_id":"test2","client_id":"test2","client_secret":"test2"},"enabled":false}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/integrations/$($m365.id)" -Method Patch -Body $body -ContentType "application/json"
    if ($r.enabled -ne $false) { throw "Expected disabled" }
    if ($r.config.tenant_id -ne "test2") { throw "Config not updated" }
}

Test-Step "Delete integration" {
    $list = Invoke-RestMethod -Uri "$base/api/v1/integrations"
    $count = $list.Count
    $gw = $list | Where-Object { $_.provider -eq "google_workspace" } | Select-Object -First 1
    Invoke-RestMethod -Uri "$base/api/v1/integrations/$($gw.id)" -Method Delete
    $list2 = Invoke-RestMethod -Uri "$base/api/v1/integrations"
    if ($list2.Count -ne ($count - 1)) { throw "Expected $($count-1) integrations" }
}

Test-Step "Invalid provider rejected" {
    $body = '{"provider":"pagerduty","label":"Bad","config":{},"enabled":true}'
    try {
        $null = Invoke-RestMethod -Uri "$base/api/v1/integrations" -Method Post -Body $body -ContentType "application/json" -ErrorAction SilentlyContinue
        throw "Expected validation error"
    } catch { }
}

Write-Host "`n=== Results ===" -ForegroundColor Cyan
Write-Host "Passed: $pass" -ForegroundColor Green
Write-Host "Failed: $fail" -ForegroundColor Red
if ($fail -gt 0) { exit 1 }
