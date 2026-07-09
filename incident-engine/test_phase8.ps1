Write-Host "=== Phase 8: Alert Aggregation & Noise Reduction ===" -ForegroundColor Cyan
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

# 1. Create a suppression rule
Test-Step "Create suppression rule" {
    $body = '{"name":"Suppress low-risk","conditions":{"risk_score":{"lte":0.1}},"enabled":true,"reason":"Low risk noise"}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/suppression-rules" -Method Post -Body $body -ContentType "application/json"
    if ($r.id -lt 1) { throw "No id returned" }
}

# 2. List suppression rules
Test-Step "List suppression rules" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/suppression-rules"
    if ($r.Count -lt 1) { throw "Expected at least 1 rule" }
}

# 3. Analyze a low-risk alert (should be suppressed)
Test-Step "Analyze low-risk (suppressed)" {
    $ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $body = '{"ticket_id":"PH8-SUP-' + $ts + '","source_ip":"10.0.0.1","destination_ip":"192.168.1.1","alert_type":"port_scan","log_data":{"protocol":"tcp","service":"http","flag":"REJ","count":5,"diff_srv_rate":0.01,"dst_host_count":10,"dst_host_srv_count":10,"dst_host_same_srv_rate":0.95,"dst_host_diff_srv_rate":0.05,"dst_host_same_src_port_rate":0.9,"dst_host_srv_diff_host_rate":0.05,"dst_host_serror_rate":0.01,"dst_host_srv_serror_rate":0.01,"dst_host_rerror_rate":0.01,"dst_host_srv_rerror_rate":0.01,"src_bytes":60,"dst_bytes":1500,"land":0,"wrong_fragment":0,"urgent":0,"hot":0,"num_failed_logins":0,"logged_in":1,"num_compromised":0,"root_shell":0,"su_attempted":0,"num_root":0,"num_file_creations":0,"num_shells":0,"num_access_files":0,"num_outbound_cmds":0,"is_host_login":0,"is_guest_login":0,"serror_rate":0.01,"srv_serror_rate":0.01,"rerror_rate":0.01,"srv_rerror_rate":0.01,"same_srv_rate":0.98,"diff_srv_rate":0.02,"srv_count":10,"srv_diff_host_rate":0.02,"duration":5}}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/analyze" -Method Post -Body $body -ContentType "application/json"
    $ticket = $r.ticket_id
    $detail = Invoke-RestMethod -Uri "$base/api/v1/incidents/$ticket"
    if ($detail.suppressed -ne $true) { throw "Expected suppressed=True, got $($detail.suppressed)" }
    Write-Host "    reason='$($detail.suppression_reason)'" -ForegroundColor Gray
}

# 4. Analyze a high-risk alert (should NOT be suppressed)
Test-Step "Analyze high-risk (not suppressed)" {
    $ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $body = '{"ticket_id":"PH8-HI-' + $ts + '","source_ip":"10.0.0.2","destination_ip":"192.168.1.1","alert_type":"port_scan","log_data":{"protocol":"tcp","service":"http","flag":"REJ","count":999,"diff_srv_rate":0.99,"dst_host_count":255,"dst_host_srv_count":255,"dst_host_same_srv_rate":0.01,"dst_host_diff_srv_rate":0.99,"dst_host_same_src_port_rate":0.0,"dst_host_srv_diff_host_rate":0.99,"dst_host_serror_rate":0.5,"dst_host_srv_serror_rate":0.5,"dst_host_rerror_rate":0.1,"dst_host_srv_rerror_rate":0.1,"src_bytes":100,"dst_bytes":50,"land":0,"wrong_fragment":0,"urgent":0,"hot":0,"num_failed_logins":0,"logged_in":0,"num_compromised":0,"root_shell":0,"su_attempted":0,"num_root":0,"num_file_creations":0,"num_shells":0,"num_access_files":0,"num_outbound_cmds":0,"is_host_login":0,"is_guest_login":0,"serror_rate":0.5,"srv_serror_rate":0.5,"rerror_rate":0.1,"srv_rerror_rate":0.1,"same_srv_rate":0.1,"diff_srv_rate":0.9,"srv_count":100,"srv_diff_host_rate":0.9,"duration":10}}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/analyze" -Method Post -Body $body -ContentType "application/json"
    $ticket = $r.ticket_id
    $detail = Invoke-RestMethod -Uri "$base/api/v1/incidents/$ticket"
    if ($detail.suppressed -ne $false) { throw "Expected suppressed=False, got $($detail.suppressed)" }
    Write-Host "    risk=$($r.risk_score) suppressed=$($detail.suppressed)" -ForegroundColor Gray
}

# 5. Test grouping — create two alerts from same IP
Test-Step "Alerts grouped by source IP" {
    $ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $body1 = '{"ticket_id":"PH8-G1-' + $ts + '","source_ip":"10.0.0.50","destination_ip":"192.168.1.1","alert_type":"port_scan","log_data":{"protocol":"tcp","service":"http","flag":"REJ","count":100,"diff_srv_rate":0.5,"dst_host_count":100,"dst_host_srv_count":50,"dst_host_same_srv_rate":0.5,"dst_host_diff_srv_rate":0.5,"dst_host_same_src_port_rate":0.5,"dst_host_srv_diff_host_rate":0.5,"dst_host_serror_rate":0.1,"dst_host_srv_serror_rate":0.1,"dst_host_rerror_rate":0.1,"dst_host_srv_rerror_rate":0.1,"src_bytes":100,"dst_bytes":100,"land":0,"wrong_fragment":0,"urgent":0,"hot":0,"num_failed_logins":0,"logged_in":1,"num_compromised":0,"root_shell":0,"su_attempted":0,"num_root":0,"num_file_creations":0,"num_shells":0,"num_access_files":0,"num_outbound_cmds":0,"is_host_login":0,"is_guest_login":0,"serror_rate":0.1,"srv_serror_rate":0.1,"rerror_rate":0.1,"srv_rerror_rate":0.1,"same_srv_rate":0.5,"diff_srv_rate":0.5,"srv_count":50,"srv_diff_host_rate":0.5,"duration":5}}'
    $body2 = '{"ticket_id":"PH8-G2-' + $ts + '","source_ip":"10.0.0.50","destination_ip":"192.168.1.1","alert_type":"port_scan","log_data":{"protocol":"tcp","service":"http","flag":"REJ","count":150,"diff_srv_rate":0.6,"dst_host_count":120,"dst_host_srv_count":60,"dst_host_same_srv_rate":0.4,"dst_host_diff_srv_rate":0.6,"dst_host_same_src_port_rate":0.4,"dst_host_srv_diff_host_rate":0.6,"dst_host_serror_rate":0.15,"dst_host_srv_serror_rate":0.15,"dst_host_rerror_rate":0.15,"dst_host_srv_rerror_rate":0.15,"src_bytes":150,"dst_bytes":150,"land":0,"wrong_fragment":0,"urgent":0,"hot":0,"num_failed_logins":0,"logged_in":1,"num_compromised":0,"root_shell":0,"su_attempted":0,"num_root":0,"num_file_creations":0,"num_shells":0,"num_access_files":0,"num_outbound_cmds":0,"is_host_login":0,"is_guest_login":0,"serror_rate":0.15,"srv_serror_rate":0.15,"rerror_rate":0.15,"srv_rerror_rate":0.15,"same_srv_rate":0.4,"diff_srv_rate":0.6,"srv_count":60,"srv_diff_host_rate":0.6,"duration":10}}'
    $r1 = Invoke-RestMethod -Uri "$base/api/v1/analyze" -Method Post -Body $body1 -ContentType "application/json"
    $r2 = Invoke-RestMethod -Uri "$base/api/v1/analyze" -Method Post -Body $body2 -ContentType "application/json"
    $d1 = Invoke-RestMethod -Uri "$base/api/v1/incidents/$($r1.ticket_id)"
    $d2 = Invoke-RestMethod -Uri "$base/api/v1/incidents/$($r2.ticket_id)"
    if ($d1.group_id -ne $d2.group_id) { throw "Expected same group_id, got $($d1.group_id) vs $($d2.group_id)" }
    Write-Host "    Both in group_id=$($d1.group_id)" -ForegroundColor Gray
}

# 6. List groups
Test-Step "List incident groups" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/groups"
    if ($r.Count -lt 1) { throw "Expected at least 1 group" }
    Write-Host "    Found $($r.Count) groups" -ForegroundColor Gray
    $r | ForEach-Object { Write-Host "      [$($_.id)] $($_.name) count=$($_.incident_count)" -ForegroundColor Gray }
}

# 7. Get incidents in a group
Test-Step "Get grouped incidents" {
    $groups = Invoke-RestMethod -Uri "$base/api/v1/groups"
    if ($groups.Count -eq 0) { throw "No groups found" }
    $incidents = Invoke-RestMethod -Uri "$base/api/v1/groups/$($groups[0].id)/incidents"
    if ($incidents.Count -lt 2) { throw "Expected at least 2 incidents in group, got $($incidents.Count)" }
    Write-Host "    Group $($groups[0].id) has $($incidents.Count) incidents" -ForegroundColor Gray
}

# 8. Update suppression rule
Test-Step "Update suppression rule" {
    $rules = Invoke-RestMethod -Uri "$base/api/v1/suppression-rules"
    if ($rules.Count -eq 0) { throw "No rules found" }
    $body = '{"name":"Suppress updated","conditions":{"risk_score":{"lte":0.2}},"enabled":false,"reason":"Disabled"}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/suppression-rules/$($rules[0].id)" -Method Patch -Body $body -ContentType "application/json"
    if ($r.enabled -ne $false) { throw "Expected enabled=False" }
    Write-Host "    Updated: name=$($r.name) enabled=$($r.enabled)" -ForegroundColor Gray
}

# 9. Delete a suppression rule
Test-Step "Delete suppression rule" {
    $rules = Invoke-RestMethod -Uri "$base/api/v1/suppression-rules"
    $count = $rules.Count
    if ($count -eq 0) { throw "No rules to delete" }
    Invoke-RestMethod -Uri "$base/api/v1/suppression-rules/$($rules[0].id)" -Method Delete
    $rules2 = Invoke-RestMethod -Uri "$base/api/v1/suppression-rules"
    if ($rules2.Count -ne ($count - 1)) { throw "Expected $($count-1) rules, got $($rules2.Count)" }
}

# 10. Suppressed incidents appear in alerts list
Test-Step "Suppressed incidents in alerts list" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/alerts"
    $suppressed = $r.incidents | Where-Object { $_.suppressed -eq "True" }
    if ($suppressed.Count -lt 1) { throw "Expected at least 1 suppressed incident in alerts" }
    Write-Host "    Found $($suppressed.Count) suppressed incidents" -ForegroundColor Gray
}

Write-Host "`n=== Results ===" -ForegroundColor Cyan
Write-Host "Passed: $pass" -ForegroundColor Green
Write-Host "Failed: $fail" -ForegroundColor Red
if ($fail -gt 0) { exit 1 }
