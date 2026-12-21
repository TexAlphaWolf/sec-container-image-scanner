# The real measurement: public images (bench\images.txt) and the trap image (bench\trap), each scanned by imgscan,
# Trivy and Grype. Every scanner runs in Docker with no network, reading the same `docker save` archive; their
# databases are downloaded at the start (imgscan's by .\tools\get_data.ps1, run it first, the same day).
# Usage: .\tools\run_real.ps1 [-List bench\images.txt] [-Out results] [-KeepImages]
param(
    [string]$List = "bench\images.txt",
    [string]$Out = "results",
    [string]$Trivy = "0.77.0",
    [string]$Grype = "v0.124.0",
    [switch]$KeepImages
)
$ErrorActionPreference = "Continue"
if (-not (Test-Path data\osv\index\meta.json)) { Write-Host "run .\tools\get_data.ps1 first"; exit 1 }

function Slug([string]$name) { ($name.ToLower() -replace '[^a-z0-9.]+', '-').Trim('-') }
function Write-Json($path, $obj) {
    [IO.File]::WriteAllText($path, ($obj | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding $false))
}

if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force -Path $Out, data\images | Out-Null
$outFull = (Resolve-Path -LiteralPath $Out).Path
$imgFull = (Resolve-Path -LiteralPath data\images).Path
$osvFull = (Resolve-Path -LiteralPath data\osv).Path
$trivyImage = "aquasec/trivy:$Trivy"
$grypeImage = "anchore/grype:$Grype"

Write-Host "== images: imgscan, the trap, Trivy $Trivy, Grype $Grype =="
docker build -t imgscan .
if ($LASTEXITCODE -ne 0) { Write-Host "docker build failed"; exit 1 }
docker build -t imgscan-trap:1.0 bench\trap
if ($LASTEXITCODE -ne 0) { Write-Host "the trap image did not build"; exit 1 }
docker pull -q $trivyImage | Out-Null
docker pull -q $grypeImage | Out-Null

Write-Host "== databases (the only step with network for the scanners) =="
docker volume create imgscan-trivy-cache | Out-Null
docker volume create imgscan-grype-cache | Out-Null
docker run --rm -v imgscan-trivy-cache:/cache $trivyImage image --download-db-only --cache-dir /cache --quiet
docker run --rm -v imgscan-trivy-cache:/cache $trivyImage image --download-java-db-only --cache-dir /cache --quiet
docker run --rm -v imgscan-grype-cache:/cache -e GRYPE_DB_CACHE_DIR=/cache $grypeImage db update
$trivyDb = (docker run --rm -v imgscan-trivy-cache:/cache $trivyImage version --cache-dir /cache --format json | Out-String | ConvertFrom-Json).VulnerabilityDB
$grypeDb = (docker run --rm -v imgscan-grype-cache:/cache -e GRYPE_DB_CACHE_DIR=/cache $grypeImage db status -o json | Out-String | ConvertFrom-Json)
$osvDate = (Get-Content data\osv\downloaded.txt -Raw).Trim()
docker run --rm --network none -v "${osvFull}:/osv:ro" imgscan db /osv --release Debian:11 --release Debian:12 --release Alpine:v3.18 --release Alpine:v3.21
Write-Host "OSV export $osvDate; Trivy DB updated $($trivyDb.UpdatedAt); Grype DB built $($grypeDb.built)"

$names = @(Get-Content $List | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith("#") } | ForEach-Object { $_.Trim() })
$names += "imgscan-trap:1.0"
$items = @()
$n = 0
foreach ($name in $names) {
    $n++
    $trap = $name -eq "imgscan-trap:1.0"
    if (-not $trap) {
        docker pull -q $name | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Host "[$n/$($names.Count)] $name : pull failed, skipped"; continue }
    }
    $digest = if ($trap) { "" } else { (docker image inspect --format "{{index .RepoDigests 0}}" $name) }
    $slug = Slug $name
    $tar = Join-Path $imgFull "$slug.tar"
    docker save -o $tar $name
    $size = (Get-Item $tar).Length
    $dir = Join-Path $outFull $slug
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $common = @("run", "--rm", "--network", "none", "-v", "${imgFull}:/images:ro", "-v", "${dir}:/out")

    $t1 = Measure-Command { docker @common --read-only --tmpfs /tmp --cap-drop ALL -v "${osvFull}:/osv:ro" imgscan scan "/images/$slug.tar" --db /osv --json /out/imgscan.json 2>&1 | Out-File -Encoding utf8 (Join-Path $dir "imgscan.log") }
    $c1 = $LASTEXITCODE
    $t2 = Measure-Command { docker @common -v imgscan-trivy-cache:/cache $trivyImage image --input "/images/$slug.tar" --cache-dir /cache --skip-db-update --skip-java-db-update --offline-scan --scanners vuln,secret --list-all-pkgs --format json --output /out/trivy.json 2>&1 | Out-File -Encoding utf8 (Join-Path $dir "trivy.log") }
    $c2 = $LASTEXITCODE
    $t3 = Measure-Command { docker @common -v imgscan-grype-cache:/cache -e GRYPE_DB_CACHE_DIR=/cache -e GRYPE_DB_AUTO_UPDATE=false -e GRYPE_CHECK_FOR_APP_UPDATE=false $grypeImage "docker-archive:/images/$slug.tar" -o json --file /out/grype.json 2>&1 | Out-File -Encoding utf8 (Join-Path $dir "grype.log") }
    $c3 = $LASTEXITCODE
    if ($c1 -ne 0 -or $c2 -ne 0 -or $c3 -ne 0) {
        Write-Host "[$n/$($names.Count)] $name : exit codes imgscan $c1, trivy $c2, grype $c3 (see the .log files in $dir)"
    }
    $seconds = [ordered]@{ imgscan = [math]::Round($t1.TotalSeconds, 2); trivy = [math]::Round($t2.TotalSeconds, 2); grype = [math]::Round($t3.TotalSeconds, 2) }
    Write-Host ("[{0}/{1}] {2}: {3:N0} MB; imgscan {4} s, trivy {5} s, grype {6} s" -f $n, $names.Count, $name, ($size / 1MB), $seconds.imgscan, $seconds.trivy, $seconds.grype)
    $items += [ordered]@{ image = $name; slug = $slug; digest = $digest; trap = $trap; size = $size; seconds = $seconds; exit_codes = @($c1, $c2, $c3) }
    if (-not $KeepImages -and -not $trap) { Remove-Item $tar }
}

$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name.Trim()
$ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
$meta = [ordered]@{
    date = (Get-Date).ToString("yyyy-MM-dd")
    machine = "$cpu, $ram GB RAM, Docker Desktop"
    tools = [ordered]@{ imgscan = "1.0.0"; trivy = $Trivy; grype = $Grype.TrimStart("v") }
    databases = [ordered]@{ osv = "export of $osvDate"; trivy = "updated $($trivyDb.UpdatedAt)"; grype = "built $($grypeDb.built)" }
    images = $items
}
Write-Json (Join-Path $outFull "images.json") $meta

Write-Host "== summary =="
docker run --rm --network none -v "${outFull}:/results" imgscan measure /results --expected /app/bench/trap/expected.json
Write-Host "Done. Send me the whole $Out folder as a zip (Compress-Archive) and the lines printed above."
