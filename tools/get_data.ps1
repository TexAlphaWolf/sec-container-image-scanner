# Downloads OSV's database exports (one all.zip per ecosystem) into data\osv, then builds imgscan's index in Docker.
# Run it just before .\tools\run_real.ps1, so imgscan's data is as fresh as Trivy's and Grype's (which run_real.ps1
# downloads itself). Usage: .\tools\get_data.ps1 [-Ecosystems Debian,Ubuntu,Alpine,PyPI,npm]
param([string[]]$Ecosystems = @("Debian", "Ubuntu", "Alpine", "PyPI", "npm"))
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

$osv = "data\osv"
New-Item -ItemType Directory -Force -Path $osv | Out-Null
foreach ($e in $Ecosystems) {
    New-Item -ItemType Directory -Force -Path "$osv\$e" | Out-Null
    $url = "https://osv-vulnerabilities.storage.googleapis.com/$e/all.zip"
    Write-Host "downloading $url"
    curl.exe -fsSL --retry 3 -o "$osv\$e\all.zip" $url
    if ($LASTEXITCODE -ne 0) { Write-Host "could not download $e"; exit 1 }
    Write-Host ("  {0}: {1:N1} MB" -f $e, ((Get-Item "$osv\$e\all.zip").Length / 1MB))
}
Remove-Item -Recurse -Force "$osv\index" -ErrorAction SilentlyContinue
$stamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
[IO.File]::WriteAllText((Join-Path (Resolve-Path $osv).Path "downloaded.txt"), "$stamp`n", (New-Object System.Text.UTF8Encoding $false))

docker build -t imgscan .
if ($LASTEXITCODE -ne 0) { Write-Host "docker build failed"; exit 1 }
$full = (Resolve-Path -LiteralPath $osv).Path
Write-Host "building the index (once; a few minutes)"
docker run --rm --network none -v "${full}:/osv" imgscan db /osv
if ($LASTEXITCODE -ne 0) { Write-Host "could not read the OSV export"; exit 1 }
Write-Host "OSV export of $stamp ready in $osv"
