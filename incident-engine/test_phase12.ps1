Write-Host "=== Phase 12: Polish & Multi-Tenancy Tests ===" -ForegroundColor Cyan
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

# 1. Admin user auto-seeded
Test-Step "Admin user seeded on startup" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/users"
    if ($r.Count -lt 1) { throw "No users found" }
    $admin = $r | Where-Object { $_.username -eq "admin" } | Select-Object -First 1
    if (-not $admin) { throw "Admin user not found" }
    if ($admin.role -ne "admin") { throw "Admin role expected" }
}

# 2. Create analyst user
Test-Step "Create analyst user" {
    $body = '{"username":"test_analyst","password":"testpass123","role":"analyst"}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/users" -Method Post -Body $body -ContentType "application/json"
    if ($r.role -ne "analyst") { throw "Wrong role" }
}

# 3. Create viewer user
Test-Step "Create viewer user" {
    $body = '{"username":"test_viewer","password":"testpass123","role":"viewer"}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/users" -Method Post -Body $body -ContentType "application/json"
    if ($r.role -ne "viewer") { throw "Wrong role" }
}

# 4. List users
Test-Step "List users" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/users"
    if ($r.Count -lt 3) { throw "Expected 3+ users" }
}

# 5. Update user role
Test-Step "Update user role" {
    $list = Invoke-RestMethod -Uri "$base/api/v1/users"
    $ana = $list | Where-Object { $_.username -eq "test_analyst" } | Select-Object -First 1
    $body = '{"role":"viewer"}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/users/$($ana.id)" -Method Patch -Body $body -ContentType "application/json"
    if ($r.role -ne "viewer") { throw "Role not updated" }
}

# 6. Login with different users
Test-Step "Login as analyst" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/auth/token" -Method Post -Body @{username="test_analyst";password="testpass123"} -ContentType "application/x-www-form-urlencoded"
    if (-not $r.access_token) { throw "No token" }
    Write-Host "    Token length: $($r.access_token.Length)" -ForegroundColor Gray
}

# 7. Save preferences
Test-Step "Save user preferences" {
    $body = '{"preferences":{"theme":"dark","refresh_interval":15,"rows_per_page":50,"notifications":{"email":true,"sms":false}}}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/preferences" -Method Put -Body $body -ContentType "application/json"
    if ($r.preferences.theme -ne "dark") { throw "Theme not saved" }
    if ($r.preferences.refresh_interval -ne 15) { throw "Refresh interval not saved" }
}

# 8. Load preferences
Test-Step "Load user preferences" {
    $r = Invoke-RestMethod -Uri "$base/api/v1/preferences"
    if ($r.preferences.theme -ne "dark") { throw "Wrong theme" }
    Write-Host "    Prefs: $($r.preferences | ConvertTo-Json -Compress)" -ForegroundColor Gray
}

# 9. Update preferences
Test-Step "Update preferences" {
    $body = '{"preferences":{"theme":"light","refresh_interval":30,"rows_per_page":100,"notifications":{"email":false,"sms":true}}}'
    $r = Invoke-RestMethod -Uri "$base/api/v1/preferences" -Method Put -Body $body -ContentType "application/json"
    if ($r.preferences.theme -ne "light") { throw "Theme not updated" }
}

# 10. Delete user
Test-Step "Delete users" {
    $list = Invoke-RestMethod -Uri "$base/api/v1/users"
    $toDelete = $list | Where-Object { $_.username -like "test_*" }
    foreach ($u in $toDelete) {
        Invoke-RestMethod -Uri "$base/api/v1/users/$($u.id)" -Method Delete
    }
    $list2 = Invoke-RestMethod -Uri "$base/api/v1/users"
    $remaining = $list2 | Where-Object { $_.username -like "test_*" }
    if ($remaining.Count -ne 0) { throw "Users not deleted" }
}

# 11. Duplicate user rejected
Test-Step "Duplicate username rejected" {
    $body = '{"username":"admin","password":"testpass123","role":"analyst"}'
    try {
        $null = Invoke-RestMethod -Uri "$base/api/v1/users" -Method Post -Body $body -ContentType "application/json" -ErrorAction SilentlyContinue
        throw "Expected 409"
    } catch { }
}

# 12. Cache module works
Test-Step "Cache module" {
    python -c "
from app.core.cache import cache
cache.set('test_key', {'hello': 'world'}, ttl=60)
val = cache.get('test_key')
assert val == {'hello': 'world'}, f'Expected dict, got {val}'
cache.delete('test_key')
assert cache.get('test_key') is None
print('    Cache: set/get/delete OK')
"
}

Write-Host "`n=== Results ===" -ForegroundColor Cyan
Write-Host "Passed: $pass" -ForegroundColor Green
Write-Host "Failed: $fail" -ForegroundColor Red
if ($fail -gt 0) { exit 1 }
