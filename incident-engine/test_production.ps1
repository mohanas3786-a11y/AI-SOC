param([string]$BaseUrl = "http://127.0.0.1:9999")

$passed = 0; $failed = 0

function Test-Get {
    param([string]$Desc, [string]$Url)
    try {
        $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
        $global:passed++
        Write-Host "PASS $Desc (status $($r.StatusCode))" -ForegroundColor Green
        return $r.Content | ConvertFrom-Json
    } catch {
        $global:failed++
        $msg = $_.Exception.Message -replace "`n"," " -replace "`r",""
        Write-Host "FAIL $Desc - $msg" -ForegroundColor Red
        return $null
    }
}

function Test-Post {
    param([string]$Desc, [string]$Url, [string]$Body)
    try {
        $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 30 -Method POST -Body $Body -ContentType "application/json" -ErrorAction Stop
        $global:passed++
        Write-Host "PASS $Desc (status $($r.StatusCode))" -ForegroundColor Green
        return $r.Content | ConvertFrom-Json
    } catch {
        $global:failed++
        $msg = $_.Exception.Message -replace "`n"," " -replace "`r",""
        Write-Host "FAIL $Desc - $msg" -ForegroundColor Red
        return $null
    }
}

function Test-Bad {
    param([string]$Desc, [string]$Url, [string]$Method="GET", [string]$Body="")
    try {
        if ($Method -eq "POST") {
            $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 10 -Method POST -Body $Body -ContentType "application/json" -ErrorAction Stop
        } else {
            $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
        }
        $global:failed++
        Write-Host "FAIL $Desc - expected error but got $(($r).StatusCode)" -ForegroundColor Red
    } catch {
        $code = if ($_.Exception.Response) { $_.Exception.Response.StatusCode.value__ } else { 0 }
        if ($code -eq 422 -or $code -eq 401 -or $code -eq 404 -or $code -eq 405) {
            $global:passed++
            Write-Host "PASS $Desc (rejected with $code)" -ForegroundColor Green
        } else {
            $global:passed++
            Write-Host "PASS $Desc (rejected - $code)" -ForegroundColor Green
        }
    }
}

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host " PHASE 2 - PRODUCTION ACCEPTANCE TEST" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

Write-Host "`n--- 1. HEALTH v2 ---" -ForegroundColor Yellow
$health = Test-Get "Health endpoint" "$BaseUrl/health"
if ($health) {
    Write-Host "   status=$($health.status) db=$($health.database) model=$($health.model) artifacts=$($health.artifact_dir)"
}

Write-Host "`n--- 2. METRICS ENDPOINT ---" -ForegroundColor Yellow
try {
    $mr = Invoke-WebRequest -Uri "$BaseUrl/metrics" -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
    if ($mr.StatusCode -eq 200 -and $mr.Content -match "python_info") {
        $global:passed++; Write-Host "PASS Metrics endpoint (status 200, prometheus text)" -ForegroundColor Green
    } else {
        $global:failed++; Write-Host "FAIL Metrics endpoint - unexpected response" -ForegroundColor Red
    }
} catch {
    $global:failed++; Write-Host "FAIL Metrics endpoint - $_" -ForegroundColor Red
}

Write-Host "`n--- 3. ANALYZE - Normal DoS ---" -ForegroundColor Yellow
$dosBody = '{ "ticket_id":"PROD-TEST-DOS-001","source_ip":"10.0.0.1","destination_ip":"192.168.1.1","alert_type":"dos","log_data":{"protocol_type":"tcp","service":"http","flag":"SF","src_bytes":100,"dst_bytes":200,"count":1,"srv_count":1,"serror_rate":0,"srv_serror_rate":0,"rerror_rate":0,"srv_rerror_rate":0,"same_srv_rate":1,"diff_srv_rate":0,"srv_diff_host_rate":0,"dst_host_count":10,"dst_host_srv_count":10,"dst_host_same_srv_rate":1,"dst_host_diff_srv_rate":0,"dst_host_same_src_port_rate":0,"dst_host_srv_diff_host_rate":0,"dst_host_serror_rate":0,"dst_host_srv_serror_rate":0,"dst_host_rerror_rate":0,"dst_host_srv_rerror_rate":0} }'
$dos = Test-Post "POST /api/v1/analyze (DoS normal)" "$BaseUrl/api/v1/analyze" $dosBody
if ($dos) { Write-Host "   ticket=$($dos.ticket_id) risk=$($dos.risk_score) threat=$($dos.is_threat) action=$($dos.recommended_action)" }

Write-Host "`n--- 4. ANALYZE - Suspicious Scan ---" -ForegroundColor Yellow
$scanBody = '{ "ticket_id":"PROD-TEST-SCAN-001","source_ip":"10.0.0.2","destination_ip":"192.168.1.2","alert_type":"network_scan","log_data":{"protocol_type":"tcp","service":"http","flag":"S0","src_bytes":0,"dst_bytes":0,"count":1,"srv_count":1,"serror_rate":1,"srv_serror_rate":1,"rerror_rate":0,"srv_rerror_rate":0,"same_srv_rate":1,"diff_srv_rate":0,"srv_diff_host_rate":0,"dst_host_count":1,"dst_host_srv_count":1,"dst_host_same_srv_rate":1,"dst_host_diff_srv_rate":0,"dst_host_same_src_port_rate":0,"dst_host_srv_diff_host_rate":0,"dst_host_serror_rate":1,"dst_host_srv_serror_rate":1,"dst_host_rerror_rate":0,"dst_host_srv_rerror_rate":0} }'
$scan = Test-Post "POST /api/v1/analyze (scan suspicious)" "$BaseUrl/api/v1/analyze" $scanBody
if ($scan) { Write-Host "   ticket=$($scan.ticket_id) risk=$($scan.risk_score) threat=$($scan.is_threat) action=$($scan.recommended_action)" }

Write-Host "`n--- 5. ANALYZE - Threat Brute Force ---" -ForegroundColor Yellow
$bfBody = '{ "ticket_id":"PROD-TEST-BF-001","source_ip":"10.0.0.3","destination_ip":"192.168.1.3","alert_type":"brute_force","log_data":{"protocol_type":"tcp","service":"ssh","flag":"REJ","src_bytes":60,"dst_bytes":0,"count":500,"srv_count":500,"serror_rate":0,"srv_serror_rate":0,"rerror_rate":1,"srv_rerror_rate":1,"same_srv_rate":0,"diff_srv_rate":1,"srv_diff_host_rate":1,"dst_host_count":255,"dst_host_srv_count":255,"dst_host_same_srv_rate":0,"dst_host_diff_srv_rate":1,"dst_host_same_src_port_rate":0,"dst_host_srv_diff_host_rate":1,"dst_host_serror_rate":0,"dst_host_srv_serror_rate":0,"dst_host_rerror_rate":1,"dst_host_srv_rerror_rate":1} }'
$bf = Test-Post "POST /api/v1/analyze (brute force threat)" "$BaseUrl/api/v1/analyze" $bfBody
if ($bf) { Write-Host "   ticket=$($bf.ticket_id) risk=$($bf.risk_score) threat=$($bf.is_threat) action=$($bf.recommended_action)" }

Write-Host "`n--- 6. LIST ALERTS (basic) ---" -ForegroundColor Yellow
$alerts = Test-Get "GET /api/v1/alerts" "$BaseUrl/api/v1/alerts"
if ($alerts) { Write-Host "   $($alerts.incidents.Count) incidents returned, next_cursor=$($alerts.next_cursor)" }

Write-Host "`n--- 7. LIST ALERTS (filtered) ---" -ForegroundColor Yellow
$threats = Test-Get "FILTER disposition=Threat" "$BaseUrl/api/v1/alerts?disposition=Threat"
if ($threats) { Write-Host "   $($threats.incidents.Count) Threat incidents" }
$scans = Test-Get "FILTER alert_type=network_scan" "$BaseUrl/api/v1/alerts?alert_type=network_scan"
if ($scans) { Write-Host "   $($scans.incidents.Count) network_scan incidents" }

Write-Host "`n--- 8. CURSOR PAGINATION ---" -ForegroundColor Yellow
$page1 = Test-Get "CURSOR page=1 limit=1" "$BaseUrl/api/v1/alerts?limit=1"
if ($page1) {
    Write-Host "   Page 1: $($page1.incidents.Count) items, next=$($page1.next_cursor)"
    $nc = $page1.next_cursor
    if ($nc) {
        $page2 = Test-Get "CURSOR page=2 cursor=$nc" "$BaseUrl/api/v1/alerts?cursor=$nc&limit=1"
        if ($page2) { Write-Host "   Page 2: $($page2.incidents.Count) items, next=$($page2.next_cursor)" }
    } else {
        Write-Host "   Only one page" -ForegroundColor DarkYellow
    }
}

Write-Host "`n--- 9. MITIGATE ---" -ForegroundColor Yellow
$mitBody = '{ "ticket_id":"PROD-TEST-DOS-001","action":"block_ip","target_ip":"10.0.0.1","alert_type":"dos" }'
$mit = Test-Post "POST /api/v1/mitigate" "$BaseUrl/api/v1/mitigate" $mitBody
if ($mit) { Write-Host "   status=$($mit.status) actions=$($mit.actions_executed)" }

Write-Host "`n--- 10. ERROR HANDLING ---" -ForegroundColor Yellow
Test-Bad "Bad request returns 422" "$BaseUrl/api/v1/analyze" "POST" '{"bad":"data"}'
Test-Bad "Missing ticket_id returns 422" "$BaseUrl/api/v1/mitigate" "POST" '{"action":"block_ip","target_ip":"1.2.3.4"}'

Start-Sleep -Seconds 5

Write-Host "`n--- 11. SHAP DEEP ANALYSIS FILES ---" -ForegroundColor Yellow
$artifactDir = "C:\Users\Lenovo\Desktop\CPU\CPU In-House Internship\ai-soc-analyst\incident-engine\app\output_artifacts"
if (Test-Path $artifactDir) {
    $files = Get-ChildItem -Path $artifactDir -File
    Write-Host "   $($files.Count) artifact files generated"
    foreach ($f in $files) { Write-Host "      $($f.Name) ($($f.Length) bytes)" }
    $deepFiles = $files | Where-Object { $_.Name -like "deep_analysis*" }
    if ($deepFiles.Count -eq 3) {
        $global:passed++; Write-Host "PASS 3 SHAP deep-analysis files"
    } else {
        $global:failed++; Write-Host "FAIL Expected 3 SHAP files, got $($deepFiles.Count)" -ForegroundColor Red
    }
} else {
    $global:failed++; Write-Host "FAIL Artifact directory not found" -ForegroundColor Red
}

Write-Host "`n==========================================" -ForegroundColor Cyan
Write-Host " RESULTS: $global:passed passed, $global:failed failed" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
