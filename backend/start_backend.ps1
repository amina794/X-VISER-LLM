$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here
& "$here\venv\Scripts\Activate.ps1"
$env:PYTHONHASHSEED = "0"          # fixed hash order -> same graph/score on every run
$dll = Join-Path $here "venv\Lib\site-packages\clang\native\libclang.dll"
if (Test-Path $dll) { $env:CLANG_LIBRARY_FILE = $dll } else { Write-Host "WARNING: pip libclang not found at $dll" }
python -m uvicorn main:app --host 127.0.0.1 --port 5000
