Set-Location 'C:\Users\Lenovo\Desktop\CPU\CPU In-House Internship\ai-soc-analyst\incident-engine'
Write-Host 'AI-SOC Packet Tap Launcher' -ForegroundColor Cyan
Write-Host 'Starting packet sensor on VMnet8...'
Write-Host ''
python packet_tap.py
pause
