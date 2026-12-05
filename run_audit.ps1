[CmdletBinding()]
param([switch]$SkipPython)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutputDir = Join-Path $ProjectRoot "output"
$Collector = Join-Path $ProjectRoot "collectors\collect_system.ps1"
$PythonScript = Join-Path $ProjectRoot "engine\generate_report.py"

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$jsonPath = Join-Path $OutputDir "PC_DEEP_AUDIT_DATA_$stamp.json"

Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "           PC DEEP AUDIT" -ForegroundColor Cyan
Write-Host "        READ-ONLY DIAGNOSTICS" -ForegroundColor Green
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "This program collects diagnostic metadata only."
Write-Host "It will not repair, clean, optimize, or change Windows."
Write-Host ""

try {
    & $Collector -OutputPath $jsonPath
    $collectorSucceeded = $?
    if (-not $collectorSucceeded -or -not (Test-Path -LiteralPath $jsonPath)) {
        throw "PowerShell collector did not produce the expected JSON evidence file."
    }
}
catch {
    Write-Error "Collection failed: $($_.Exception.Message)"
    exit 1
}

Write-Host ""
Write-Host "Raw evidence saved: $jsonPath" -ForegroundColor Green

if (-not $SkipPython) {
    $pythonCmd = Get-Command py -ErrorAction SilentlyContinue
    if ($pythonCmd) {
        $pythonExe = "py"
        $pythonArgs = @("-3", $PythonScript, "--input", $jsonPath, "--output-dir", $OutputDir)
    }
    else {
        $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
        if (-not $pythonCmd) {
            Write-Warning "Python was not found. JSON evidence is available; install Python 3.10+ and ReportLab, then run the PDF generator manually."
            exit 0
        }
        $pythonExe = "python"
        $pythonArgs = @($PythonScript, "--input", $jsonPath, "--output-dir", $OutputDir)
    }

    & $pythonExe @pythonArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "PDF generation failed. Raw JSON evidence is preserved."
        exit $LASTEXITCODE
    }
}

Write-Host ""
Write-Host "Audit completed. Check the output folder." -ForegroundColor Green
Write-Host "Output: $OutputDir"
exit 0
