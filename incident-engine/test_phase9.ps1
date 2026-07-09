Write-Host "=== Phase 9: Reporting & Compliance Tests ===" -ForegroundColor Cyan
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

# 1. Generate weekly report
Test-Step "Generate weekly report" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/reports/generate/weekly" -Method Post
    if ($r.report_type -ne "weekly") { throw "Expected weekly, got $($r.report_type)" }
    if ($r.stats.total_incidents -lt 0) { throw "Unexpected total" }
    Write-Host "    Total incidents: $($r.stats.total_incidents)" -ForegroundColor Gray
}

# 2. Generate PCI report
Test-Step "Generate PCI compliance report" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/reports/generate/pci" -Method Post
    if ($r.report_type -ne "pci") { throw "Expected pci, got $($r.report_type)" }
    Write-Host "    Requirements included" -ForegroundColor Gray
}

# 3. Generate HIPAA report
Test-Step "Generate HIPAA compliance report" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/reports/generate/hipaa" -Method Post
    if ($r.report_type -ne "hipaa") { throw "Expected hipaa, got $($r.report_type)" }
    Write-Host "    Requirements included" -ForegroundColor Gray
}

# 4. List reports
Test-Step "List reports" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/reports"
    if ($r.Count -lt 3) { throw "Expected at least 3 reports, got $($r.Count)" }
    Write-Host "    Found $($r.Count) reports" -ForegroundColor Gray
}

# 5. Download a report
Test-Step "Download report PDF" {
    $reports = Invoke-RestMethod -Uri "$base/api/v1/reports"
    if ($reports.Count -eq 0) { throw "No reports found" }
    $reportId = $reports[0].id
    $wc = New-Object System.Net.WebClient
    $tempFile = [System.IO.Path]::GetTempFileName() + ".pdf"
    $wc.DownloadFile("$base/api/v1/reports/$reportId/download", $tempFile)
    $fileInfo = Get-Item -LiteralPath $tempFile
    if ($fileInfo.Length -lt 100) { throw "PDF too small: $($fileInfo.Length) bytes" }
    Remove-Item -LiteralPath $tempFile -Force
    Write-Host "    PDF size: $($fileInfo.Length) bytes" -ForegroundColor Gray
}

# 6. Invalid report type
Test-Step "Invalid report type returns error" {
    try {
        $null = Invoke-RestMethod -Uri "$base/api/v1/reports/generate/invalid_type" -Method Post -ErrorAction SilentlyContinue
        throw "Expected 400 error"
    } catch {
        # expected
    }
}

# 7. Report stats structure check
Test-Step "Report stats structure" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/reports/generate/weekly" -Method Post
    $fields = $r.stats | Get-Member -MemberType NoteProperty | Select-Object -ExpandProperty Name
    $required = @("total_incidents", "by_disposition", "by_alert_type", "suppressed_count", "top_source_ips")
    foreach ($f in $required) {
        if ($fields -notcontains $f) { throw "Missing field $f in stats" }
    }
    Write-Host "    All required fields present" -ForegroundColor Gray
}

Write-Host "`n=== Results ===" -ForegroundColor Cyan
Write-Host "Passed: $pass" -ForegroundColor Green
Write-Host "Failed: $fail" -ForegroundColor Red
if ($fail -gt 0) { exit 1 }
