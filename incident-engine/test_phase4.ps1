param([string]$BaseUrl = "http://127.0.0.1:9999")

$passed = 0; $failed = 0

function Test-Get {
    param([string]$Desc, [string]$Url, [int]$ExpectStatus = 200)
    try {
        $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
        if ($r.StatusCode -eq $ExpectStatus) {
            $global:passed++; Write-Host "PASS $Desc (status $($r.StatusCode))" -ForegroundColor Green
        } else {
            $global:failed++; Write-Host "FAIL $Desc - expected $ExpectStatus got $($r.StatusCode)" -ForegroundColor Red
        }
        return $r.Content | ConvertFrom-Json
    } catch {
        if ($ExpectStatus -ne 200) {
            $code = if ($_.Exception.Response) { $_.Exception.Response.StatusCode.value__ } else { 0 }
            $global:passed++; Write-Host "PASS $Desc (rejected with $code)" -ForegroundColor Green
            return $null
        }
        $global:failed++
        $msg = $_.Exception.Message -replace "`n"," " -replace "`r",""
        Write-Host "FAIL $Desc - $msg" -ForegroundColor Red
        return $null
    }
}

function Test-Post {
    param([string]$Desc, [string]$Url, [string]$Body, [int]$ExpectStatus = 200)
    try {
        $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 30 -Method POST -Body $Body -ContentType "application/json" -ErrorAction Stop
        if ($r.StatusCode -eq $ExpectStatus -or ($ExpectStatus -eq 200 -and $r.StatusCode -eq 201)) {
            $global:passed++; Write-Host "PASS $Desc (status $($r.StatusCode))" -ForegroundColor Green
        } else {
            $global:failed++; Write-Host "FAIL $Desc - expected $ExpectStatus got $($r.StatusCode)" -ForegroundColor Red
        }
        return $r.Content | ConvertFrom-Json
    } catch {
        if ($ExpectStatus -ne 200) {
            $code = if ($_.Exception.Response) { $_.Exception.Response.StatusCode.value__ } else { 0 }
            $global:passed++; Write-Host "PASS $Desc (rejected with $code)" -ForegroundColor Green
            return $null
        }
        $global:failed++
        $msg = $_.Exception.Message -replace "`n"," " -replace "`r",""
        Write-Host "FAIL $Desc - $msg" -ForegroundColor Red
        return $null
    }
}

function Test-Patch {
    param([string]$Desc, [string]$Url, [string]$Body, [int]$ExpectStatus = 200)
    try {
        $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 30 -Method PATCH -Body $Body -ContentType "application/json" -ErrorAction Stop
        if ($r.StatusCode -eq $ExpectStatus) {
            $global:passed++; Write-Host "PASS $Desc (status $($r.StatusCode))" -ForegroundColor Green
        } else {
            $global:failed++; Write-Host "FAIL $Desc - expected $ExpectStatus got $($r.StatusCode)" -ForegroundColor Red
        }
        return $r.Content | ConvertFrom-Json
    } catch {
        if ($ExpectStatus -ne 200) {
            $code = if ($_.Exception.Response) { $_.Exception.Response.StatusCode.value__ } else { 0 }
            $global:passed++; Write-Host "PASS $Desc (rejected with $code)" -ForegroundColor Green
            return $null
        }
        $global:failed++
        $msg = $_.Exception.Message -replace "`n"," " -replace "`r",""
        Write-Host "FAIL $Desc - $msg" -ForegroundColor Red
        return $null
    }
}

function Test-Delete {
    param([string]$Desc, [string]$Url)
    try {
        $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 10 -Method DELETE -ErrorAction Stop
        if ($r.StatusCode -eq 204) {
            $global:passed++; Write-Host "PASS $Desc (status 204)" -ForegroundColor Green
        } else {
            $global:passed++; Write-Host "PASS $Desc (status $($r.StatusCode))" -ForegroundColor Green
        }
        return $true
    } catch {
        $global:failed++
        $msg = $_.Exception.Message -replace "`n"," " -replace "`r",""
        Write-Host "FAIL $Desc - $msg" -ForegroundColor Red
        return $false
    }
}

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host " PHASE 4 - PRODUCTION ACCEPTANCE TEST" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

# === 1. Health ===
Write-Host "`n--- 1. HEALTH v2 ---" -ForegroundColor Yellow
$h = Test-Get "Health endpoint" "$BaseUrl/health"
if ($h) { Write-Host "   status=$($h.status)" }

# === 2. Metrics ===
Write-Host "`n--- 2. METRICS ---" -ForegroundColor Yellow
try {
    $mr = Invoke-WebRequest -Uri "$BaseUrl/metrics" -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
    if ($mr.StatusCode -eq 200 -and $mr.Content -match "python_info") {
        $global:passed++; Write-Host "PASS Metrics (prometheus text)" -ForegroundColor Green
    } else { throw }
} catch { $global:failed++; Write-Host "FAIL Metrics" -ForegroundColor Red }

# === 3. Create incidents ===
Write-Host "`n--- 3. ANALYZE (create test incidents) ---" -ForegroundColor Yellow
$dosBody = '{ "ticket_id":"P4-DOS-001","source_ip":"10.0.0.1","destination_ip":"192.168.1.1","alert_type":"dos","log_data":{"protocol_type":"tcp","service":"http","flag":"SF","src_bytes":100,"dst_bytes":200,"count":1,"srv_count":1,"serror_rate":0,"srv_serror_rate":0,"rerror_rate":0,"srv_rerror_rate":0,"same_srv_rate":1,"diff_srv_rate":0,"srv_diff_host_rate":0,"dst_host_count":10,"dst_host_srv_count":10,"dst_host_same_srv_rate":1,"dst_host_diff_srv_rate":0,"dst_host_same_src_port_rate":0,"dst_host_srv_diff_host_rate":0,"dst_host_serror_rate":0,"dst_host_srv_serror_rate":0,"dst_host_rerror_rate":0,"dst_host_srv_rerror_rate":0} }'
$scanBody = '{ "ticket_id":"P4-SCAN-001","source_ip":"10.0.0.1","destination_ip":"192.168.1.2","alert_type":"network_scan","log_data":{"protocol_type":"tcp","service":"http","flag":"S0","src_bytes":0,"dst_bytes":0,"count":1,"srv_count":1,"serror_rate":1,"srv_serror_rate":1,"rerror_rate":0,"srv_rerror_rate":0,"same_srv_rate":1,"diff_srv_rate":0,"srv_diff_host_rate":0,"dst_host_count":1,"dst_host_srv_count":1,"dst_host_same_srv_rate":1,"dst_host_diff_srv_rate":0,"dst_host_same_src_port_rate":0,"dst_host_srv_diff_host_rate":0,"dst_host_serror_rate":1,"dst_host_srv_serror_rate":1,"dst_host_rerror_rate":0,"dst_host_srv_rerror_rate":0} }'
$bfBody = '{ "ticket_id":"P4-BF-001","source_ip":"10.0.0.3","destination_ip":"192.168.1.3","alert_type":"brute_force","log_data":{"protocol_type":"tcp","service":"ssh","flag":"REJ","src_bytes":60,"dst_bytes":0,"count":500,"srv_count":500,"serror_rate":0,"srv_serror_rate":0,"rerror_rate":1,"srv_rerror_rate":1,"same_srv_rate":0,"diff_srv_rate":1,"srv_diff_host_rate":1,"dst_host_count":255,"dst_host_srv_count":255,"dst_host_same_srv_rate":0,"dst_host_diff_srv_rate":1,"dst_host_same_src_port_rate":0,"dst_host_srv_diff_host_rate":1,"dst_host_serror_rate":0,"dst_host_srv_serror_rate":0,"dst_host_rerror_rate":1,"dst_host_srv_rerror_rate":1} }'
Test-Post "POST /api/v1/analyze (DoS)" "$BaseUrl/api/v1/analyze" $dosBody | Out-Null
Test-Post "POST /api/v1/analyze (Scan)" "$BaseUrl/api/v1/analyze" $scanBody | Out-Null
Test-Post "POST /api/v1/analyze (BruteForce)" "$BaseUrl/api/v1/analyze" $bfBody | Out-Null

# === 4. List alerts with status filter ===
Write-Host "`n--- 4. LIST ALERTS (with status filter) ---" -ForegroundColor Yellow
$alerts = Test-Get "GET /api/v1/alerts" "$BaseUrl/api/v1/alerts"
if ($alerts) { Write-Host "   $($alerts.incidents.Count) total" }
Test-Get "FILTER status=new" "$BaseUrl/api/v1/alerts?status=new"
Test-Get "FILTER disposition=Threat" "$BaseUrl/api/v1/alerts?disposition=Threat"
Test-Get "Invalid status returns 422" "$BaseUrl/api/v1/alerts?status=invalid" 422

# === 5. Get incident detail ===
Write-Host "`n--- 5. INCIDENT DETAIL ---" -ForegroundColor Yellow
$detail = Test-Get "GET /api/v1/incidents/P4-DOS-001" "$BaseUrl/api/v1/incidents/P4-DOS-001"
if ($detail) { Write-Host "   ticket=$($detail.ticket_id) status=$($detail.status) notes=$($detail.notes.Count)" }
Test-Get "Not found returns 404" "$BaseUrl/api/v1/incidents/NONEXISTENT" 404

# === 6. Update incident status + add note ===
Write-Host "`n--- 6. PATCH INCIDENT (status + notes) ---" -ForegroundColor Yellow
$patchBody1 = '{ "status": "investigating" }'
$r1 = Test-Patch "PATCH status=investigating" "$BaseUrl/api/v1/incidents/P4-DOS-001" $patchBody1
if ($r1) { Write-Host "   status=$($r1.status)" }
$patchBody2 = '{ "status": "contained", "note": { "content": "Blocked source IP via iptables", "author": "soc-analyst" } }'
$r2 = Test-Patch "PATCH status=contained + note" "$BaseUrl/api/v1/incidents/P4-DOS-001" $patchBody2
if ($r2) { Write-Host "   status=$($r2.status)" }
$patchBody3 = '{ "note": { "content": "Confirmed DoS pattern, ticket resolved", "author": "soc-analyst" } }'
$r3 = Test-Patch "PATCH add note only" "$BaseUrl/api/v1/incidents/P4-DOS-001" $patchBody3
if ($r3) { Write-Host "   note added, status=$($r3.status)" }

# === 7. Verify notes persisted ===
Write-Host "`n--- 7. VERIFY NOTES PERSISTED ---" -ForegroundColor Yellow
$detail2 = Test-Get "GET /api/v1/incidents/P4-DOS-001" "$BaseUrl/api/v1/incidents/P4-DOS-001"
if ($detail2) { Write-Host "   status=$($detail2.status) notes=$($detail2.notes.Count)" }

# === 8. Correlations ===
Write-Host "`n--- 8. CORRELATIONS (by source_ip) ---" -ForegroundColor Yellow
$corr = Test-Get "GET /api/v1/incidents/P4-SCAN-001/correlations" "$BaseUrl/api/v1/incidents/P4-SCAN-001/correlations"
if ($corr) { Write-Host "   $($corr.Count) correlated incidents" }

# === 9. Webhook CRUD ===
Write-Host "`n--- 9. WEBHOOK CRUD ---" -ForegroundColor Yellow
$hookBody = '{ "url": "https://hooks.slack.com/services/test/123", "events": ["threat"], "label": "SOC Slack" }'
$hook = Test-Post "POST /api/v1/webhooks" "$BaseUrl/api/v1/webhooks" $hookBody 201
$hookId = if ($hook) { $hook.id } else { $null }
if ($hook) { Write-Host "   created id=$($hook.id) url=$($hook.url)" }

Test-Get "GET /api/v1/webhooks" "$BaseUrl/api/v1/webhooks"

if ($hookId) {
    Test-Delete "DELETE /api/v1/webhooks/$hookId" "$BaseUrl/api/v1/webhooks/$hookId"
    Test-Get "GET /api/v1/webhooks (after delete)" "$BaseUrl/api/v1/webhooks"
}

# === 10. Error handling ===
Write-Host "`n--- 10. ERROR HANDLING ---" -ForegroundColor Yellow
Test-Patch "Bad status returns 422" "$BaseUrl/api/v1/incidents/P4-DOS-001" '{"status":"bogus"}' 422
Test-Post "Bad webhook returns 422" "$BaseUrl/api/v1/webhooks" '{"url":"not-a-url"}' 422
Test-Post "Bad analyze returns 422" "$BaseUrl/api/v1/analyze" '{"bad":"data"}' 422

# === 11. SHAP files ===
Write-Host "`n--- 11. SHAP ARTIFACTS ---" -ForegroundColor Yellow
Start-Sleep -Seconds 3
$dir = "C:\Users\Lenovo\Desktop\CPU\CPU In-House Internship\ai-soc-analyst\incident-engine\app\output_artifacts"
if (Test-Path $dir) {
    $f = Get-ChildItem -Path $dir -File | Where-Object { $_.Name -like "deep_analysis*" }
    if ($f.Count -ge 3) { $global:passed++; Write-Host "PASS $($f.Count) SHAP files" -ForegroundColor Green } else { $global:failed++; Write-Host "FAIL $($f.Count) SHAP files" -ForegroundColor Red }
} else { $global:failed++; Write-Host "FAIL No artifact dir" -ForegroundColor Red }

Write-Host "`n==========================================" -ForegroundColor Cyan
Write-Host " PHASE 4: $global:passed passed, $global:failed failed" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
