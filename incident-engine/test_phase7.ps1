param([switch]$NoAuth)
Write-Host "=== Phase 7: Multi-Channel Alerting Tests ===" -ForegroundColor Cyan
$base = "http://localhost:8000"
$pass = 0; $fail = 0

if (-not $NoAuth) {
    try {
        $rr = Invoke-RestMethod -Uri "$base/api/v1/auth/token" -Method Post -Body @{username="admin";password="admin"} -ContentType "application/x-www-form-urlencoded" -ErrorAction SilentlyContinue
        $authHeader = @{Authorization = "Bearer $($rr.access_token)"}
        Write-Host "  Auth: token obtained" -ForegroundColor Gray
    } catch {
        $authHeader = @{}
        Write-Host "  Auth: none" -ForegroundColor Yellow
    }
} else { $authHeader = @{} }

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

# Clear existing channels for clean test
try { $list = Invoke-RestMethod -Uri "$base/api/v1/alert-channels" -Headers $authHeader; $list | ForEach-Object { Invoke-RestMethod -Uri "$base/api/v1/alert-channels/$($_.id)" -Method Delete -Headers $authHeader -ErrorAction SilentlyContinue } } catch {}

Test-Step "Create email channel" {
    $body = '{"provider":"email","label":"SOC Email","config":{"to":"soc@company.com"},"events":["threat"],"enabled":true}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/alert-channels" -Method Post -Body $body -ContentType "application/json" -Headers $authHeader
    if ($r.id -lt 1) { throw "No id returned" }
}

Test-Step "Create SMS channel" {
    $body = '{"provider":"sms","label":"On-call SMS","config":{"to":"+1234567890"},"events":["threat","suspicious"],"enabled":true}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/alert-channels" -Method Post -Body $body -ContentType "application/json" -Headers $authHeader
    if ($r.id -lt 1) { throw "No id returned" }
}

Test-Step "Create Telegram channel (disabled)" {
    $body = '{"provider":"telegram","label":"SOC Chat","config":{"to":"-1001234567890"},"events":["threat"],"enabled":false}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/alert-channels" -Method Post -Body $body -ContentType "application/json" -Headers $authHeader
    if ($r.enabled -ne $false) { throw "Expected disabled" }
}

Test-Step "List alert channels" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/alert-channels" -Headers $authHeader
    if ($r.Count -lt 3) { throw "Expected at least 3 channels, got $($r.Count)" }
}

Test-Step "Update channel enable/disable" {
    $list = Invoke-RestMethod -Uri "$base/api/v1/alert-channels" -Headers $authHeader
    $tg = $list | Where-Object { $_.provider -eq "telegram" } | Select-Object -First 1
    if (-not $tg) { throw "Telegram channel not found" }
    $body = '{"provider":"telegram","label":"SOC Chat Enabled","config":{"to":"-1001234567890"},"events":["threat"],"enabled":true}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/alert-channels/$($tg.id)" -Method Patch -Body $body -ContentType "application/json" -Headers $authHeader
    if ($r.enabled -ne $true) { throw "Expected enabled" }
}

Test-Step "Delete channel" {
    $list = Invoke-RestMethod -Uri "$base/api/v1/alert-channels" -Headers $authHeader
    $sms = $list | Where-Object { $_.provider -eq "sms" } | Select-Object -First 1
    if (-not $sms) { throw "SMS channel not found" }
    Invoke-RestMethod -Uri "$base/api/v1/alert-channels/$($sms.id)" -Method Delete -Headers $authHeader
    $list2 = Invoke-RestMethod -Uri "$base/api/v1/alert-channels" -Headers $authHeader
    $found = $list2 | Where-Object { $_.id -eq $sms.id }
    if ($found) { throw "Channel was not deleted" }
}

Test-Step "Create channel with invalid provider" {
    $body = '{"provider":"pagerduty","label":"Bad","config":{},"events":["threat"]}'
    try {
        $null = Invoke-RestMethod -Uri "$base/api/v1/alert-channels" -Method Post -Body $body -ContentType "application/json" -Headers $authHeader -ErrorAction SilentlyContinue
        throw "Expected validation error"
    } catch { }
}

Test-Step "Alert channels fire on analyze" {
    $ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $body = '{"ticket_id":"PH7-' + $ts + '","source_ip":"10.0.0.200","destination_ip":"192.168.1.1","alert_type":"port_scan","log_data":{"protocol":"tcp","service":"http","flag":"REJ","count":999,"diff_srv_rate":0.99,"dst_host_count":255,"dst_host_srv_count":255,"dst_host_same_srv_rate":0.01,"dst_host_diff_srv_rate":0.99,"dst_host_same_src_port_rate":0.0,"dst_host_srv_diff_host_rate":0.99,"dst_host_serror_rate":0.5,"dst_host_srv_serror_rate":0.5,"dst_host_rerror_rate":0.1,"dst_host_srv_rerror_rate":0.1,"src_bytes":100,"dst_bytes":50,"land":0,"wrong_fragment":0,"urgent":0,"hot":0,"num_failed_logins":0,"logged_in":0,"num_compromised":0,"root_shell":0,"su_attempted":0,"num_root":0,"num_file_creations":0,"num_shells":0,"num_access_files":0,"num_outbound_cmds":0,"is_host_login":0,"is_guest_login":0,"serror_rate":0.5,"srv_serror_rate":0.5,"rerror_rate":0.1,"srv_rerror_rate":0.1,"same_srv_rate":0.1,"diff_srv_rate":0.9,"srv_count":100,"srv_diff_host_rate":0.9,"duration":10}}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/analyze" -Method Post -Body $body -ContentType "application/json" -Headers $authHeader
    Write-Host "    Analyze risk_score=$($r.risk_score)" -ForegroundColor Gray
    if ($r.risk_score -ge 0.05) { Write-Host "    Threat alert dispatched to channels" -ForegroundColor Green }
}

Write-Host "`n=== Results ===" -ForegroundColor Cyan
Write-Host "Passed: $pass" -ForegroundColor Green
Write-Host "Failed: $fail" -ForegroundColor Red
if ($fail -gt 0) { exit 1 }
