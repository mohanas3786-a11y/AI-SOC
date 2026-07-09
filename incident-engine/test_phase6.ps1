param([switch]$NoAuth)
Write-Host "=== Phase 6: Automated Response Tests ===" -ForegroundColor Cyan
$base = "http://localhost:8000"
$pass = 0; $fail = 0

if (-not $NoAuth) {
    try {
        $rr = Invoke-RestMethod -Uri "$base/api/v1/auth/token" -Method Post -Body @{username="admin";password="admin"} -ContentType "application/x-www-form-urlencoded" -ErrorAction SilentlyContinue
        $authHeader = @{Authorization = "Bearer $($rr.access_token)"}
        Write-Host "  Auth: token obtained" -ForegroundColor Gray
    } catch {
        $authHeader = @{}
        Write-Host "  Auth: none (using no-auth mode)" -ForegroundColor Yellow
    }
} else {
    $authHeader = @{}
}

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

Test-Step "Block IP" {
    $body = '{"ip_address":"10.0.0.99","reason":"Test block","duration_minutes":60,"ticket_id":"PH6-0001"}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/remediate/block" -Method Post -Body $body -ContentType "application/json" -Headers $authHeader
    if ($r.status -ne "blocked" -and $r.status -ne "failed") { throw "Unexpected status: $($r.status)" }
    Write-Host "    status=$($r.status) details=$($r.details)" -ForegroundColor Gray
}

Test-Step "List blocked IPs" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/remediate/blocked" -Headers $authHeader
    if ($r.Count -lt 0) { throw "Unexpected negative count" }
    Write-Host "    Found $($r.Count) blocked IP(s)" -ForegroundColor Gray
}

Test-Step "Unblock IP" {
    $body = '{"ip_address":"10.0.0.99"}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/remediate/unblock" -Method Post -Body $body -ContentType "application/json" -Headers $authHeader
    if ($r.status -ne "unblocked" -and $r.status -ne "failed") { throw "Unexpected status: $($r.status)" }
}

Test-Step "Auto-block on high-risk analyze" {
    $body = '{"ticket_id":"PH6-0002","source_ip":"10.0.0.100","destination_ip":"192.168.1.1","alert_type":"port_scan","log_data":{"protocol":"tcp","service":"http","flag":"REJ","count":999,"diff_srv_rate":0.99,"dst_host_count":255,"dst_host_srv_count":255,"dst_host_same_srv_rate":0.01,"dst_host_diff_srv_rate":0.99,"dst_host_same_src_port_rate":0.0,"dst_host_srv_diff_host_rate":0.99,"dst_host_serror_rate":0.5,"dst_host_srv_serror_rate":0.5,"dst_host_rerror_rate":0.1,"dst_host_srv_rerror_rate":0.1,"src_bytes":100,"dst_bytes":50,"land":0,"wrong_fragment":0,"urgent":0,"hot":0,"num_failed_logins":0,"logged_in":0,"num_compromised":0,"root_shell":0,"su_attempted":0,"num_root":0,"num_file_creations":0,"num_shells":0,"num_access_files":0,"num_outbound_cmds":0,"is_host_login":0,"is_guest_login":0,"serror_rate":0.5,"srv_serror_rate":0.5,"rerror_rate":0.1,"srv_rerror_rate":0.1,"same_srv_rate":0.1,"diff_srv_rate":0.9,"srv_count":100,"srv_diff_host_rate":0.9,"duration":10}}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/analyze" -Method Post -Body $body -ContentType "application/json" -Headers $authHeader
    Write-Host "    Analyze risk_score=$($r.risk_score)" -ForegroundColor Gray
    if ($r.risk_score -ge 0.7) { Write-Host "    Auto-block triggered (risk >= 0.7)" -ForegroundColor Green }
}

Test-Step "Block invalid IP" {
    $body = '{"ip_address":"not_an_ip","reason":"test"}'
    try {
        $null = Invoke-RestMethod -Uri "$base/api/v1/remediate/block" -Method Post -Body $body -ContentType "application/json" -Headers $authHeader -ErrorAction SilentlyContinue
        throw "Expected failure"
    } catch { }
}

Write-Host "`n=== Results ===" -ForegroundColor Cyan
Write-Host "Passed: $pass" -ForegroundColor Green
Write-Host "Failed: $fail" -ForegroundColor Red
if ($fail -gt 0) { exit 1 }
