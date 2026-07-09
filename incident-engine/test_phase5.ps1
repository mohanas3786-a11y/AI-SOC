$ErrorActionPreference = "Stop"
$api = "http://127.0.0.1:8000"
$pass = 0
$fail = 0
$total = 0

function Test-Step {
    param($Name, $ScriptBlock)
    $script:total++
    try {
        $result = & $ScriptBlock
        Write-Host "  PASS  $Name" -ForegroundColor Green
        $script:pass++
        return $result
    } catch {
        Write-Host "  FAIL  $Name : $_" -ForegroundColor Red
        $script:fail++
        return $null
    }
}

Write-Host "`n=== Phase 5 Production Tests ===" -ForegroundColor Cyan

# -- Health -------------------------------------------------------------------
Test-Step "Health endpoint" { Invoke-RestMethod -Uri "$api/health" -TimeoutSec 5 }

# -- Analyze ------------------------------------------------------------------
$body = @{
    ticket_id = "PH5-0001"
    source_ip = "10.0.0.55"
    destination_ip = "192.168.1.100"
    alert_type = "recon_scan"
    log_data = @{
        protocol = "tcp"
        service = "http"
        flag = "SF"
        src_bytes = 450
        dst_bytes = 1200
        count = 50
        diff_srv_rate = 0.4
        dst_host_count = 25
        dst_host_srv_count = 10
        dst_host_diff_srv_rate = 0.3
    }
} | ConvertTo-Json

Test-Step "Analyze creates incident" {
    $r = Invoke-RestMethod -Uri "$api/api/v1/analyze" -Method Post -Body $body -ContentType "application/json" -TimeoutSec 30
    if ($r.ticket_id -ne "PH5-0001") { throw "Wrong ticket_id" }
    $r
}

Test-Step "Duplicate ticket returns 409" {
    try {
        Invoke-RestMethod -Uri "$api/api/v1/analyze" -Method Post -Body $body -ContentType "application/json" -TimeoutSec 10
        throw "Expected 409"
    } catch {
        if ($_.Exception.Response.StatusCode -ne 409) { throw "Expected 409 got $($_.Exception.Response.StatusCode)" }
    }
}

# -- Triage Rules -------------------------------------------------------------

Test-Step "Create triage rule" {
    $ruleBody = @{
        name = "High-risk scan"
        conditions = @{
            alert_type = "recon_scan"
            risk_score = @{ gte = 0.3 }
        }
        assign_team = "tier2"
        priority = 1
        enabled = $true
    } | ConvertTo-Json
    $r = Invoke-RestMethod -Uri "$api/api/v1/rules" -Method Post -Body $ruleBody -ContentType "application/json" -TimeoutSec 10
    if ($r.name -ne "High-risk scan") { throw "Wrong name" }
    $script:ruleId = $r.id
    $r
}

Test-Step "List triage rules" {
    $rules = Invoke-RestMethod -Uri "$api/api/v1/rules" -TimeoutSec 10
    if ($rules.Count -lt 1) { throw "Expected at least 1 rule" }
    $rules
}

Test-Step "Update triage rule" {
    $updateBody = @{
        name = "High-risk scan v2"
        conditions = @{
            alert_type = "recon_scan"
            risk_score = @{ gte = 0.5 }
        }
        assign_team = "tier1"
        priority = 2
        enabled = $false
    } | ConvertTo-Json
    $r = Invoke-RestMethod -Uri "$api/api/v1/rules/$script:ruleId" -Method Patch -Body $updateBody -ContentType "application/json" -TimeoutSec 10
    if ($r.priority -ne 2) { throw "Priority not updated" }
    $r
}

Test-Step "Delete triage rule" {
    Invoke-RestMethod -Uri "$api/api/v1/rules/$script:ruleId" -Method Delete -TimeoutSec 10
    $r = Invoke-RestMethod -Uri "$api/api/v1/rules" -TimeoutSec 10
    if ($r.Count -ne 0) { throw "Expected 0 rules after delete, got $($r.Count)" }
}

# -- Auto-Triage via Analyze --------------------------------------------------

Test-Step "Re-create rule for auto-triage test" {
    $ruleBody = @{
        name = "High-risk scan"
        conditions = @{
            alert_type = "recon_scan"
            risk_score = @{ gte = 0.0 }
        }
        assign_team = "tier2"
        priority = 1
        enabled = $true
    } | ConvertTo-Json
    $r = Invoke-RestMethod -Uri "$api/api/v1/rules" -Method Post -Body $ruleBody -ContentType "application/json" -TimeoutSec 10
    $script:ruleId = $r.id
    $r
}

Test-Step "Analyze triggers auto-triage" {
    $body2 = @{
        ticket_id = "PH5-0002"
        source_ip = "10.0.0.99"
        destination_ip = "192.168.1.200"
        alert_type = "recon_scan"
        log_data = @{
            protocol = "tcp"
            service = "http"
            flag = "REJ"
            src_bytes = 100
            dst_bytes = 50
            count = 200
            diff_srv_rate = 0.9
            dst_host_count = 100
            dst_host_srv_count = 5
            dst_host_diff_srv_rate = 0.8
        }
    } | ConvertTo-Json
    $r = Invoke-RestMethod -Uri "$api/api/v1/analyze" -Method Post -Body $body2 -ContentType "application/json" -TimeoutSec 30
    if ($r.ticket_id -ne "PH5-0002") { throw "Wrong ticket_id" }
    $r
}

Test-Step "Incident has assigned team and priority" {
    $inc = Invoke-RestMethod -Uri "$api/api/v1/incidents/PH5-0002" -TimeoutSec 10
    if ($inc.assigned_team -ne "tier2") { throw "Expected tier2 got '$($inc.assigned_team)'" }
    if ($inc.priority -ne 1) { throw "Expected priority 1 got $($inc.priority)" }
}

# -- Enrichment ---------------------------------------------------------------

Test-Step "Enrich incident (VirusTotal no-key fallback)" {
    $r = Invoke-RestMethod -Uri "$api/api/v1/enrich/PH5-0002" -Method Post -TimeoutSec 30
    if ($r.ticket_id -ne "PH5-0002") { throw "Wrong ticket_id" }
    if ($r.enrichment.provider -ne "virustotal") { throw "Expected virustotal provider" }
    $r
}

Test-Step "Incident shows enrichment data after enrich" {
    $inc = Invoke-RestMethod -Uri "$api/api/v1/incidents/PH5-0002" -TimeoutSec 10
    if ($inc.enrichment_data.provider -ne "virustotal") { throw "Enrichment not persisted" }
}

# -- Reports ------------------------------------------------------------------

Test-Step "Dashboard summary" {
    $s = Invoke-RestMethod -Uri "$api/api/v1/reports/summary" -TimeoutSec 10
    if ($s.total_incidents -lt 2) { throw "Expected at least 2 incidents, got $($s.total_incidents)" }
    if ($s.by_disposition.Count -eq 0) { throw "Expected non-empty by_disposition" }
    $s
}

Test-Step "Incident report" {
    $rpt = Invoke-RestMethod -Uri "$api/api/v1/reports/incidents/PH5-0002" -TimeoutSec 10
    if ($rpt.ticket_id -ne "PH5-0002") { throw "Wrong ticket_id" }
    if ($rpt.assigned_team -ne "tier2") { throw "Missing assigned_team in report" }
    if ($rpt.priority -ne 1) { throw "Missing priority in report" }
    if ($rpt.enrichment_data.Count -eq 0) { throw "Missing enrichment_data in report" }
    $rpt
}

Test-Step "Incident report for non-existent returns 404" {
    try {
        Invoke-RestMethod -Uri "$api/api/v1/reports/incidents/DOESNOTEXIST" -TimeoutSec 10
        throw "Expected 404"
    } catch {
        if ($_.Exception.Response.StatusCode -ne 404) { throw "Expected 404" }
    }
}

# -- Cleanup rule -------------------------------------------------------------
Test-Step "Delete auto-triage test rule" {
    Invoke-RestMethod -Uri "$api/api/v1/rules/$script:ruleId" -Method Delete -TimeoutSec 10
}

# -- Errors -------------------------------------------------------------------

Test-Step "Enrich non-existent incident returns 404" {
    try {
        Invoke-RestMethod -Uri "$api/api/v1/enrich/DOESNOTEXIST" -Method Post -TimeoutSec 10
        throw "Expected 404"
    } catch {
        if ($_.Exception.Response.StatusCode -ne 404) { throw "Expected 404 got $($_.Exception.Response.StatusCode)" }
    }
}

Test-Step "Update non-existent rule returns 404" {
    try {
        $b = @{name="x"; conditions=@{}; assign_team=""; priority=0; enabled=$true} | ConvertTo-Json
        Invoke-RestMethod -Uri "$api/api/v1/rules/99999" -Method Patch -Body $b -ContentType "application/json" -TimeoutSec 10
        throw "Expected 404"
    } catch {
        if ($_.Exception.Response.StatusCode -ne 404) { throw "Expected 404" }
    }
}

Test-Step "Delete non-existent rule returns 404" {
    try {
        Invoke-WebRequest -Uri "$api/api/v1/rules/99999" -Method Delete -TimeoutSec 10
        throw "Expected 404"
    } catch {
        if ($_.Exception.Response.StatusCode -ne 404) { throw "Expected 404" }
    }
}

# -- Summary ------------------------------------------------------------------
Write-Host "`n=== Results ===" -ForegroundColor Cyan
Write-Host "Total: $total  Passed: $pass  Failed: $fail" -ForegroundColor $(if ($fail -eq 0) { "Green" } else { "Red" })
if ($fail -gt 0) { exit 1 }
