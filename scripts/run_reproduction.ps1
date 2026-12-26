$ErrorActionPreference = "Stop"

if (-not (Test-Path ".\.venv\Scripts\python.exe")) {
    throw "Khong tim thay .venv. Tao moi truong bang: py -3.13 -m venv .venv"
}

$python = Resolve-Path ".\.venv\Scripts\python.exe"

function Invoke-PythonStep {
    param([string[]]$Arguments)
    & $python @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Python step failed (exit $LASTEXITCODE): $($Arguments -join ' ')"
    }
}

Invoke-PythonStep @("-m", "pip", "install", "-r", "requirements-lock.txt")
Invoke-PythonStep @("src\prepare_data.py")
Invoke-PythonStep @("src\verify_acvp_gcm.py")
Invoke-PythonStep @("src\run_implementation_tests.py")
Invoke-PythonStep @("src\run_nonce_misuse_tests.py")
Invoke-PythonStep @("src\run_experiments.py")
Invoke-PythonStep @("src\plot.py")
Invoke-PythonStep @("src\plot.py", "--gcm-acvp")
Invoke-PythonStep @("src\plot.py", "--class-imbalance")
Invoke-PythonStep @("src\plot.py", "--error-by-scenario")
Invoke-PythonStep @("docs\figures\draw_diagrams.py")
Invoke-PythonStep @("docs\figures\restyle_charts.py")
Invoke-PythonStep @("src\demo_consequence.py")
Invoke-PythonStep @("-m", "pytest", "-q")
