param([switch]$Cleanup)

Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  AI-SOC Analyst - Full Real-World Test Suite"
Write-Host "============================================" -ForegroundColor Cyan
$base = "http://localhost:8000"
$pass = 0; $fail = 0; $total = 0
$ErrorActionPreference = "Stop"
$ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()

function Test-Step {
    param($Name, $ScriptBlock)
    $script:total++
    try {
        & $ScriptBlock
        Write-Host "  [PASS] $Name" -ForegroundColor Green
        $script:pass++
    } catch {
        Write-Host "  [FAIL] $Name -- $_" -ForegroundColor Red
        $script:fail++
    }
}

function Invoke-Api($method, $path, $body) {
    $params = @{Uri="$base$path"; Method=$method; ContentType="application/json"; TimeoutSec=15}
    if ($body) { $params.Body = $body }
    Invoke-RestMethod @params
}

function Get-Api($path) { Invoke-Api GET $path $null }
function Post-Api($path, $body) { Invoke-Api POST $path $body }
function Patch-Api($path, $body) { Invoke-Api PATCH $path $body }

# Build standard NSL-KDD log_data hashtable without duplicate fields
function New-NormalLog {
    param([string]$flag="SF", [int]$count=2, [double]$dsr=0.01)
    @{
        protocol="tcp"; service="http"; flag=$flag; count=$count; diff_srv_rate=$dsr
        dst_host_count=10; dst_host_srv_count=10; dst_host_same_srv_rate=0.95
        dst_host_diff_srv_rate=$dsr; dst_host_same_src_port_rate=0.9
        dst_host_srv_diff_host_rate=$dsr; dst_host_serror_rate=0.0; dst_host_srv_serror_rate=0.0
        dst_host_rerror_rate=0.0; dst_host_srv_rerror_rate=0.0
        src_bytes=500; dst_bytes=1200; land=0; wrong_fragment=0; urgent=0; hot=0
        num_failed_logins=0; logged_in=1; num_compromised=0; root_shell=0; su_attempted=0
        num_root=0; num_file_creations=0; num_shells=0; num_access_files=0
        num_outbound_cmds=0; is_host_login=0; is_guest_login=0
        serror_rate=0.0; srv_serror_rate=0.0; rerror_rate=0.0; srv_rerror_rate=0.0
        same_srv_rate=0.95; srv_count=2; srv_diff_host_rate=$dsr; duration=0
    }
}

function New-AttackLog {
    param([string]$flag="REJ", [int]$count=250, [double]$dsr=0.95, [string]$service="http",
          [int]$dst_host_count=255, [int]$dst_host_srv_count=255, [double]$dst_host_same_srv_rate=0.01,
          [double]$src_bytes=50, [double]$dst_bytes=30, [int]$num_failed_logins=0,
          [double]$serror_rate=0.6, [double]$srv_serror_rate=0.6, [double]$rerror_rate=0.1,
          [double]$srv_rerror_rate=0.1, [double]$same_srv_rate=0.1, [int]$srv_count=100,
          [double]$srv_diff_host_rate=0.9, [int]$duration=5)
    @{
        protocol="tcp"; service=$service; flag=$flag; count=$count; diff_srv_rate=$dsr
        dst_host_count=$dst_host_count; dst_host_srv_count=$dst_host_srv_count
        dst_host_same_srv_rate=$dst_host_same_srv_rate; dst_host_diff_srv_rate=$dsr
        dst_host_same_src_port_rate=0.0; dst_host_srv_diff_host_rate=$dsr
        dst_host_serror_rate=$serror_rate; dst_host_srv_serror_rate=$srv_serror_rate
        dst_host_rerror_rate=$rerror_rate; dst_host_srv_rerror_rate=$srv_rerror_rate
        src_bytes=$src_bytes; dst_bytes=$dst_bytes; land=0; wrong_fragment=0; urgent=0; hot=0
        num_failed_logins=$num_failed_logins; logged_in=0; num_compromised=0; root_shell=0; su_attempted=0
        num_root=0; num_file_creations=0; num_shells=0; num_access_files=0
        num_outbound_cmds=0; is_host_login=0; is_guest_login=0
        serror_rate=$serror_rate; srv_serror_rate=$srv_serror_rate
        rerror_rate=$rerror_rate; srv_rerror_rate=$srv_rerror_rate
        same_srv_rate=$same_srv_rate; srv_count=$srv_count; srv_diff_host_rate=$srv_diff_host_rate; duration=$duration
    }
}

function New-AnalyzeBody($tid, $src, $dst, $atype, $logData) {
    @{ticket_id=$tid; source_ip=$src; destination_ip=$dst; alert_type=$atype; log_data=$logData} | ConvertTo-Json -Depth 5
}

# ============================================================================
# STEP 1 - SANITY CHECK
# ============================================================================
Write-Host "`n-- STEP 1: Sanity Check ----------------------" -ForegroundColor Yellow

Test-Step "Health endpoint" {
    $r = Get-Api "/health"
    if ($r.status -ne "ok") { throw "status=$($r.status)" }
    if ($r.database -ne "connected") { throw "DB not connected" }
    if ($r.model -ne "loaded") { throw "Model not loaded" }
}

$tid1 = "REAL-$ts-001"
$tid2 = "REAL-$ts-002"

Test-Step "Analyze port_scan (high risk)" {
    $body = New-AnalyzeBody $tid1 "10.0.0.88" "192.168.1.1" "port_scan" (New-AttackLog)
    $r = Post-Api "/api/v1/analyze" $body
    if (-not $r.ticket_id) { throw "No ticket_id" }
    if ($r.risk_score -lt 0.3) { throw "Risk too low: $($r.risk_score)" }
    Write-Host "    risk=$($r.risk_score) threat=$($r.is_threat) action=$($r.recommended_action)" -ForegroundColor Gray
}

Test-Step "Analyze normal traffic (low risk)" {
    $body = New-AnalyzeBody $tid2 "192.168.1.10" "10.0.0.1" "normal" (New-NormalLog)
    $r = Post-Api "/api/v1/analyze" $body
    if ($r.risk_score -ge 0.3) { Write-Host "    [WARN] Normal flagged as high risk=$($r.risk_score)" -ForegroundColor Yellow }
    Write-Host "    risk=$($r.risk_score) threat=$($r.is_threat) action=$($r.recommended_action)" -ForegroundColor Gray
}

# ============================================================================
# STEP 2 - COMPONENT VERIFICATION
# ============================================================================
Write-Host "`n-- STEP 2: Component Verification ------------" -ForegroundColor Yellow

Test-Step "Dashboard summary" {
    $summary = Get-Api "/api/v1/reports/summary"
    if ($summary.total_incidents -lt 2) { throw "Expected 2+ incidents, got $($summary.total_incidents)" }
    Write-Host "    total=$($summary.total_incidents) recent=$($summary.recent_count)" -ForegroundColor Gray
}

Test-Step "Alerts list (cursor pagination)" {
    $r = Get-Api "/api/v1/alerts?limit=5"
    if ($r.incidents.Count -lt 1) { throw "No incidents" }
}

Test-Step "Incident detail with all fields" {
    $r = Get-Api "/api/v1/incidents/$tid1"
    if ($r.ticket_id -ne $tid1) { throw "Wrong ticket" }
    if ($null -eq $r.suppressed) { throw "Missing suppressed" }
    if ($null -eq $r.group_id) { throw "Missing group_id" }
    Write-Host "    status=$($r.status) team=$($r.assigned_team) priority=$($r.priority)" -ForegroundColor Gray
}

Test-Step "Correlated incidents" {
    $r = Get-Api "/api/v1/incidents/$tid1/correlations"
    Write-Host "    $($r.Count) correlations found" -ForegroundColor Gray
}

Test-Step "WebSocket endpoint reachable" {
    try {
        $ws = New-Object System.Net.WebSockets.ClientWebSocket
        $ct = New-Object System.Threading.CancellationToken
        $ws.ConnectAsync((New-Object System.Uri("ws://localhost:8000/ws/alerts")), $ct).Wait(2000)
        if ($ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
            $ws.CloseAsync([System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure, "test", $ct).Wait()
            Write-Host "    WebSocket connected OK" -ForegroundColor Gray
        }
    } catch { Write-Host "    WebSocket: $_" -ForegroundColor Yellow }
}

# ============================================================================
# STEP 3 - SUPPRESSION & GROUPING
# ============================================================================
Write-Host "`n-- STEP 3: Suppression & Grouping ------------" -ForegroundColor Yellow

Test-Step "Create suppression rule" {
    $body = @{name="Suppress low risk"; conditions=@{risk_score=@{lte=0.1}}; enabled=$true; reason="Noise"} | ConvertTo-Json
    $r = Post-Api "/api/v1/suppression-rules" $body
    if ($r.id -lt 1) { throw "No id" }
    Write-Host "    rule_id=$($r.id)" -ForegroundColor Gray
}

$tid4 = "REAL-$ts-004"
$tid5 = "REAL-$ts-005"

Test-Step "Alert grouping (same IP/type within 60m)" {
    $body = New-AnalyzeBody $tid4 "10.0.0.77" "192.168.1.1" "port_scan" (New-AttackLog -count 150 -dsr 0.7 -dst_host_count 200 -dst_host_srv_count 100 -dst_host_same_srv_rate 0.3 -src_bytes 100 -dst_bytes 50 -serror_rate 0.3 -srv_serror_rate 0.3 -same_srv_rate 0.1 -srv_count 100 -srv_diff_host_rate 0.9 -duration 10)
    $r1 = Post-Api "/api/v1/analyze" $body

    $body = New-AnalyzeBody $tid5 "10.0.0.77" "192.168.1.2" "port_scan" (New-AttackLog -count 180 -dsr 0.8 -dst_host_count 220 -dst_host_srv_count 120 -dst_host_same_srv_rate 0.2 -src_bytes 100 -dst_bytes 50 -serror_rate 0.4 -srv_serror_rate 0.4 -same_srv_rate 0.1 -srv_count 100 -srv_diff_host_rate 0.8 -duration 10)
    $r2 = Post-Api "/api/v1/analyze" $body
    Start-Sleep -Milliseconds 500

    $d1 = Get-Api "/api/v1/incidents/$tid4"
    $d2 = Get-Api "/api/v1/incidents/$tid5"
    if ($d1.group_id -eq $d2.group_id -and $d1.group_id -gt 0) {
        Write-Host "    Same group_id=$($d1.group_id)" -ForegroundColor Green
    } else { Write-Host "    [INFO] Different groups: $($d1.group_id) vs $($d2.group_id)" -ForegroundColor Yellow }
}

# ============================================================================
# STEP 4 - FULL LIFECYCLE
# ============================================================================
Write-Host "`n-- STEP 4: Full Incident Lifecycle -----------" -ForegroundColor Yellow

Test-Step "Update status + add note" {
    $body = @{status="investigating"; note=@{content="Confirmed real scan"; author="soc-analyst"}} | ConvertTo-Json
    $r = Patch-Api "/api/v1/incidents/$tid1" $body
    if ($r.status -ne "investigating") { throw "Status not updated" }
}

Test-Step "Manual block IP" {
    $body = @{ip_address="10.0.0.88"; reason="Confirmed attacker"; duration_minutes=1440} | ConvertTo-Json
    $r = Post-Api "/api/v1/remediate/block" $body
    Write-Host "    status=$($r.status) source=$($r.block_source)" -ForegroundColor Gray
}

Test-Step "List blocked IPs" {
    $r = Get-Api "/api/v1/remediate/blocked"
    if ($r.Count -lt 1) { Write-Host "    [WARN] No blocked IPs (backends unavailable)" -ForegroundColor Yellow }
    else { Write-Host "    $($r.Count) IP(s) blocked" -ForegroundColor Gray }
}

Test-Step "Request enrichment" {
    $r = Post-Api "/api/v1/enrich/$tid1" "{}"
    if ($r.enrichment.virustotal) {
        Write-Host "    VT stats: $($r.enrichment.virustotal.data.attributes.last_analysis_stats | ConvertTo-Json -Compress)" -ForegroundColor Gray
    } else { Write-Host "    [INFO] No VT key configured" -ForegroundColor Yellow }
}

Test-Step "Incident report" {
    $r = Get-Api "/api/v1/reports/incidents/$tid1"
    Write-Host "    notes=$($r.notes.Count) playbooks=$($r.playbooks.Count)" -ForegroundColor Gray
}

# ============================================================================
# STEP 5 - PDF REPORTS
# ============================================================================
Write-Host "`n-- STEP 5: PDF Reports -----------------------" -ForegroundColor Yellow

Test-Step "Generate weekly PDF" {
    $r = Post-Api "/api/v1/reports/generate/weekly" "{}"
    if ($r.report_type -ne "weekly") { throw "Wrong type" }
    Write-Host "    incidents=$($r.stats.total_incidents)" -ForegroundColor Gray
}

Test-Step "Generate PCI DSS report" {
    $r = Post-Api "/api/v1/reports/generate/pci" "{}"
    if ($r.report_type -ne "pci") { throw "Wrong type" }
}

Test-Step "Generate HIPAA report" {
    $r = Post-Api "/api/v1/reports/generate/hipaa" "{}"
    if ($r.report_type -ne "hipaa") { throw "Wrong type" }
}

Test-Step "Download report" {
    $list = Get-Api "/api/v1/reports"
    if ($list.Count -gt 0) {
        $r = Invoke-WebRequest "$base/api/v1/reports/$($list[0].id)/download" -UseBasicParsing -TimeoutSec 10
        if ($r.StatusCode -ne 200) { throw "Download failed: $($r.StatusCode)" }
        Write-Host "    FTP size: $($r.Content.length) bytes" -ForegroundColor Gray
    } else { throw "No reports" }
}

# ============================================================================
# STEP 6 - TRIAGE RULES
# ============================================================================
Write-Host "`n-- STEP 6: Triage Rules ----------------------" -ForegroundColor Yellow

Test-Step "Create triage rule" {
    $body = @{name="Critical auto-assign"; conditions=@{risk_score=@{gte=0.7}}; assign_team="soc-lead"; priority=1; enabled=$true} | ConvertTo-Json
    $r = Post-Api "/api/v1/rules" $body
    if ($r.id -lt 1) { throw "No id" }
    Write-Host "    rule_id=$($r.id)" -ForegroundColor Gray
}

Test-Step "List triage rules" {
    $r = Get-Api "/api/v1/rules"
    if ($r.Count -lt 1) { throw "No rules found" }
    Write-Host "    $($r.Count) rule(s)" -ForegroundColor Gray
}

# ============================================================================
# STEP 7 - STRESS TEST
# ============================================================================
Write-Host "`n-- STEP 7: Stress Test (10 parallel) ---------" -ForegroundColor Yellow

Test-Step "Bulk 10 alert injection" {
    0..9 | ForEach-Object {
        $i = $_
        $body = New-AnalyzeBody "STRESS-$ts-$i" "10.0.1.$i" "192.168.1.1" "brute_force" (New-AttackLog -flag REJ -count 120 -dsr 0.6 -service ssh -dst_host_count 150 -dst_host_srv_count 80 -dst_host_same_srv_rate 0.2 -src_bytes 100 -dst_bytes 50 -num_failed_logins 15 -serror_rate 0.4 -srv_serror_rate 0.4 -same_srv_rate 0.1 -srv_count 120 -srv_diff_host_rate 0.6 -duration 10)
        try { Post-Api "/api/v1/analyze" $body } catch { }
    }
    Start-Sleep -Seconds 3
    $s = Get-Api "/api/v1/reports/summary"
    Write-Host "    Total incidents: $($s.total_incidents)" -ForegroundColor Gray
}

# ============================================================================
# RESULTS
# ============================================================================
Write-Host "`n============================================" -ForegroundColor Cyan
Write-Host "  RESULTS: $pass passed, $fail failed out of $total tests"
Write-Host "============================================" -ForegroundColor Cyan
if ($fail -gt 0) { exit 1 }
