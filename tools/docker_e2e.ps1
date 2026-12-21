# End to end inside the image, from PowerShell: the demo images are scanned against the demo OSV database, --fail-on
# sets the exit code, a demo measurement is summarised and rebuilt from its JSON, and the scanner's own image is
# scanned, with its package counts checked against dpkg-query and Python's own metadata (read-only root, no
# capabilities, no network). Needs Docker Desktop. Usage: .\tools\docker_e2e.ps1 [-Image imgscan]
param([string]$Image = "imgscan")
$ErrorActionPreference = "Stop"

$vol = "imgscan-e2e-$(Get-Random)"
$tmp = Join-Path ([IO.Path]::GetTempPath()) "imgscan-e2e-$(Get-Random)"
$base = @("--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--network", "none")
$secure = $base + @("-v", "${vol}:/data")

# Windows PowerShell 5.1 turns a program's message on stderr into an error under "Stop": every command runs with
# errors not terminating, and only its exit code and standard output are looked at.
function Invoke-Code([int[]]$Allowed, [string[]]$Mounts, [string[]]$ToolArgs) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = docker run --rm @Mounts $Image @ToolArgs 2>$null
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    if ($Allowed -notcontains $code) { throw "imgscan $ToolArgs exited with $code : $out" }
    ($out | Out-String)
}
function Invoke-Scan([string[]]$ToolArgs) { Invoke-Code @(0) $secure $ToolArgs }
function Invoke-In([string]$Entrypoint, [string[]]$ToolArgs) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = docker run --rm --entrypoint $Entrypoint -v "${vol}:/data" $Image @ToolArgs 2>$null
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    if ($code -ne 0) { throw "$Entrypoint $ToolArgs exited with $code" }
    ($out | Out-String)
}
function Assert-Contains($text, $needle) { if ($text -notmatch [regex]::Escape($needle)) { throw "expected '$needle' in: $text" } }

try {
    if ((Invoke-In "id" @("-u")).Trim() -eq "0") { throw "the image runs as root" }
    docker volume create $vol | Out-Null
    docker run --rm --user 0 -v "${vol}:/data" --entrypoint chown $Image 10001 /data
    if ($LASTEXITCODE -ne 0) { throw "could not prepare the volume" }

    Invoke-Scan @("demo", "/data/demo") | Out-Null
    $out = Invoke-Scan @("scan", "/data/demo/images/debian-app.tar", "/data/demo/images/debian-app-oci.tar", "--db", "/data/demo/osv", "--out", "/data/r")
    $want = "demo/debian-app:1.0: Debian GNU/Linux 12 (bookworm), 11 packages, 11 vulnerabilities (1 critical, 1 high), 5 secrets (3 in deleted files), 10 configuration findings"
    if (([regex]::Matches($out, [regex]::Escape($want))).Count -ne 2) { throw "the Docker archive and the OCI layout differ: $out" }
    Invoke-Code @(1) $secure @("scan", "/data/demo/images/debian-app.tar", "--db", "/data/demo/osv", "--fail-on", "CRITICAL") | Out-Null
    Invoke-Scan @("render", "/data/r/debian-app.json", "-o", "/data/r/again.md") | Out-Null
    if ((Invoke-In "cat" @("/data/r/debian-app.md")) -ne (Invoke-In "cat" @("/data/r/again.md"))) { throw "the report rebuilt from the JSON is not identical" }

    Assert-Contains (Invoke-Scan @("measure", "/data/demo/results", "--expected", "/data/demo/results/expected.json", "--out", "/data/m")) "1 images: imgscan 1, Trivy 0, Grype 0 findings"
    Assert-Contains (Invoke-In "cat" @("/data/m/measure.md")) "| imgscan | 3/3 | 5/5 | 3/3 | 10/10 |"

    # the database mounted read-only, the way the real one is used
    $ro = $base + @("-v", "${vol}:/in:ro")
    Assert-Contains (Invoke-Code @(0) $ro @("scan", "/in/demo/images/alpine-app.tar", "--db", "/in/demo/osv")) "demo/alpine-app:1.0: Alpine Linux v3.18, 4 packages, 1 vulnerabilities (0 critical, 0 high)"

    # the scanner's own image: a real Debian image with Python packages
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    docker save $Image -o (Join-Path $tmp "self.tar")
    if ($LASTEXITCODE -ne 0) { throw "docker save failed" }
    if ($IsLinux) { chmod 755 $tmp; chmod 644 (Join-Path $tmp "self.tar") }
    Invoke-Code @(0) ($secure + @("-v", "${tmp}:/img:ro")) @("scan", "/img/self.tar", "--json", "/data/self.json") | Out-Null
    $self = (Invoke-In "cat" @("/data/self.json")) | ConvertFrom-Json
    $debHere = [int]$self.summary.packages_by_kind.deb
    $pyHere = @($self.packages | Where-Object { $_.kind -eq "python" -and $_.path -notmatch "/_vendor/" }).Count  # pip's vendored copies are extra
    $debDpkg = @((docker run --rm --entrypoint dpkg-query $Image -W -f '${db:Status-Abbrev} ${Package}\n') | Where-Object { $_ -match '^[ih]i' }).Count
    $pyMeta = [int]((docker run --rm --entrypoint python $Image -c "import importlib.metadata as m; print(len({d.metadata['Name'].lower() for d in m.distributions()}))") | Out-String).Trim()
    if ($debHere -ne $debDpkg -or $debHere -le 50) { throw "Debian packages: imgscan $debHere, dpkg-query $debDpkg" }
    if ($pyHere -ne $pyMeta -or $pyHere -le 5) { throw "Python packages: imgscan $pyHere, importlib.metadata $pyMeta" }

    Invoke-Code @(2) $secure @("scan", "/data/nope.tar") | Out-Null
    Write-Host "docker end-to-end: OK ($debHere Debian and $pyHere Python packages in the scanner's own image, as dpkg and Python count them)"
}
finally {
    $ErrorActionPreference = "Continue"
    docker volume rm -f $vol 2>&1 | Out-Null
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
