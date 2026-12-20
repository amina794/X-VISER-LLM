# Run from the backend folder:  .\tests\RUN_TESTS.ps1
$env:XVISER_USE_MODEL="0"; $env:XVISER_USE_DEVIGN="0"
pytest -v 2>&1 | Tee-Object tests\reports\pytest_run.txt
pytest -s -k print_rtm
Get-Content tests\reports\completion_report.txt
