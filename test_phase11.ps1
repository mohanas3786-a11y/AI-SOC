Write-Host "=== Phase 11: Deploy & Infrastructure Tests ===" -ForegroundColor Cyan
$root = "C:\Users\Lenovo\Desktop\CPU\CPU In-House Internship\ai-soc-analyst"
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

# 1. deploy/ directory exists
Test-Step "deploy/ directory exists" {
    if (-not (Test-Path "$root/deploy")) { throw "deploy/ not found" }
}

# 2. setup.sh exists and is valid shell script
Test-Step "setup.sh exists" {
    $f = "$root/deploy/setup.sh"
    if (-not (Test-Path $f)) { throw "setup.sh not found" }
    $content = Get-Content $f -Raw
    if ($content -notmatch "#!/usr/bin/env bash") { throw "Missing shebang" }
    if ($content -notmatch "apt-get") { throw "Missing apt-get" }
    if ($content -notmatch "systemctl") { throw "Missing systemctl" }
}

# 3. systemd service file
Test-Step "systemd service file" {
    $f = "$root/deploy/ai-soc-analyst.service"
    if (-not (Test-Path $f)) { throw "Service file not found" }
    $content = Get-Content $f -Raw
    if ($content -notmatch "\[Unit\]") { throw "Missing [Unit]" }
    if ($content -notmatch "uvicorn") { throw "Missing uvicorn" }
    if ($content -notmatch "/opt/ai-soc-analyst") { throw "Wrong install path" }
}

# 4. update.sh
Test-Step "update.sh exists" {
    $f = "$root/deploy/update.sh"
    if (-not (Test-Path $f)) { throw "update.sh not found" }
    $content = Get-Content $f -Raw
    if ($content -notmatch "git pull") { throw "Missing git pull" }
    if ($content -notmatch "systemctl restart") { throw "Missing restart" }
}

# 5. setup-wizard.py
Test-Step "setup-wizard.py exists" {
    $f = "$root/deploy/setup-wizard.py"
    if (-not (Test-Path $f)) { throw "setup-wizard.py not found" }
    $content = Get-Content $f -Raw
    if ($content -notmatch "ENV_TEMPLATE") { throw "Missing ENV_TEMPLATE" }
    if ($content -notmatch "DISABLE_AUTH") { throw "Missing DISABLE_AUTH" }
    if ($content -notmatch "VIRUSTOTAL_API_KEY") { throw "Missing VIRUSTOTAL_API_KEY" }
}

# 6. nginx config
Test-Step "nginx.conf exists" {
    $f = "$root/deploy/nginx.conf"
    if (-not (Test-Path $f)) { throw "nginx.conf not found" }
    $content = Get-Content $f -Raw
    if ($content -notmatch "proxy_pass") { throw "Missing proxy_pass" }
    if ($content -notmatch "Upgrade") { throw "Missing WebSocket upgrade" }
    if ($content -notmatch "location /ws") { throw "Missing WS location" }
}

# 7. docker-compose.yml for production
Test-Step "docker-compose.yml has production settings" {
    $f = "$root/docker-compose.yml"
    if (-not (Test-Path $f)) { throw "docker-compose.yml not found" }
    $content = Get-Content $f -Raw
    if ($content -notmatch "restart: unless-stopped") { throw "Missing restart policy" }
    if ($content -notmatch "healthcheck") { throw "Missing healthcheck" }
    if ($content -notmatch "VIRUSTOTAL_API_KEY") { throw "Missing env vars" }
    if ($content -notmatch "AUTO_BLOCK_THRESHOLD") { throw "Missing AUTO_BLOCK_THRESHOLD" }
    if ($content -notmatch "service_healthy") { throw "Missing depends_on condition" }
}

# 8. All files are non-empty
$files = @(
    "$root/deploy/setup.sh",
    "$root/deploy/ai-soc-analyst.service",
    "$root/deploy/update.sh",
    "$root/deploy/setup-wizard.py",
    "$root/deploy/nginx.conf",
    "$root/docker-compose.yml"
)
Test-Step "All deploy files are non-empty" {
    foreach ($f in $files) {
        $fi = Get-Item -LiteralPath $f
        if ($fi.Length -eq 0) { throw "$f is empty" }
    }
}

Write-Host "`n=== Results ===" -ForegroundColor Cyan
Write-Host "Passed: $pass" -ForegroundColor Green
Write-Host "Failed: $fail" -ForegroundColor Red
if ($fail -gt 0) { exit 1 }
