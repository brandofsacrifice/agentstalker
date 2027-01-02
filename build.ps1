$ErrorActionPreference = 'Stop'
$go = if (Get-Command go -ErrorAction SilentlyContinue) { (Get-Command go).Source } else { 'C:\Program Files\Go\bin\go.exe' }

New-Item -ItemType Directory -Force -Path 'dist' | Out-Null
$env:CGO_ENABLED = '0'

Write-Host '[1/3] Running go vet...' -ForegroundColor Cyan
& $go vet ./...
if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }

Write-Host '[2/3] Running unit tests...' -ForegroundColor Cyan
& $go test ./...
if ($LASTEXITCODE -ne 0) { throw 'unit tests failed' }

Write-Host '[3/3] Building dist/nulliris.exe (pure-Go, native WebView2 loader, zero go-winloader)...' -ForegroundColor Cyan
& $go build -trimpath -ldflags="-H=windowsgui -s -w -buildid=" -o 'dist\nulliris.exe' './cmd/nulliris'
if ($LASTEXITCODE -ne 0) { throw 'build failed' }

$item = Get-Item 'dist\nulliris.exe'
$mb = [math]::Round($item.Length / 1MB, 2)
Write-Host "Built dist\nulliris.exe ($mb MB)" -ForegroundColor Green
