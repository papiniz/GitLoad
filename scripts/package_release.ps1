param(
    [string]$Version = "1.0.0",
    [string]$KeyPath = "$env:USERPROFILE\.gitload-release-keys\gitload_release_ecdsa_p256.key"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "=== Packaging GitLoad v$Version ===" -ForegroundColor Cyan

# 1. Ensure frontend dist exists
if (-not (Test-Path "$Root\frontend\dist\index.html")) {
    Push-Location "$Root\frontend"
    npm run build
    Pop-Location
}

# 2. Build main targets
$Vcvars = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cmd /c """$Vcvars"" && cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 && cmake --build build --target GitLoad gitload_cli gitload_sign --parallel"
if ($LASTEXITCODE -ne 0) { throw "Main C++ build failed." }

# 3. Prepare staging payload folder
$StageDir = "$Root\build\pkg_stage"
if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
Copy-Item "$Root\build\GitLoad.exe" "$StageDir\GitLoad.exe"
Copy-Item "$Root\build\WebView2Loader.dll" "$StageDir\WebView2Loader.dll"
Copy-Item "$Root\frontend\dist" "$StageDir\ui" -Recurse
Copy-Item "$Root\LICENSE" "$StageDir\LICENSE"
Copy-Item "$Root\README.md" "$StageDir\README.md"

# 4. Create payload.zip and portable zip
$DistDir = "$Root\dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
$PayloadZip = "$Root\build\payload.zip"
$PortableZip = "$DistDir\GitLoad-$Version-win64-portable.zip"
if (Test-Path $PayloadZip) { Remove-Item $PayloadZip -Force }
if (Test-Path $PortableZip) { Remove-Item $PortableZip -Force }
Compress-Archive -Path "$StageDir\*" -DestinationPath $PayloadZip -CompressionLevel Optimal
Copy-Item $PayloadZip $PortableZip

# 5. Build native installer GitLoadSetup.exe embedding payload.zip
cmd /c """$Vcvars"" && cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DGITLOAD_BUILD_INSTALLER=ON -DGITLOAD_PAYLOAD_ZIP=""$PayloadZip"" && cmake --build build --target GitLoadSetup --parallel"
if ($LASTEXITCODE -ne 0) { throw "Installer build failed." }

$SetupExe = "$DistDir\GitLoad-$Version-win64-setup.exe"
Copy-Item "$Root\build\GitLoadSetup.exe" $SetupExe -Force

# 6. Generate SHA256SUMS.txt
$SignTool = "$Root\build\gitload_sign.exe"
$SetupHash = (& $SignTool sha256 $SetupExe).Trim()
$PortHash = (& $SignTool sha256 $PortableZip).Trim()
$ManifestPath = "$DistDir\SHA256SUMS.txt"
$ManifestContent = "$SetupHash  GitLoad-$Version-win64-setup.exe`n$PortHash  GitLoad-$Version-win64-portable.zip`n"
[System.IO.File]::WriteAllText($ManifestPath, $ManifestContent, [System.Text.UTF8Encoding]::new($false))

# 7. Sign manifest with ECDSA P-256 private key stored outside repo
$SigPath = "$DistDir\SHA256SUMS.txt.sig"
if (-not (Test-Path $KeyPath)) {
    throw "Private release signing key not found at $KeyPath"
}
& $SignTool sign $KeyPath $ManifestPath $SigPath
if ($LASTEXITCODE -ne 0) { throw "Release manifest signing failed." }

# 8. Verify signature immediately
& $SignTool verify "$KeyPath.pub" $ManifestPath $SigPath
if ($LASTEXITCODE -ne 0) { throw "Release manifest signature verification failed." }

Write-Host "=== Release artifacts ready in $DistDir ===" -ForegroundColor Green
Get-ChildItem $DistDir | Format-Table Name, Length -AutoSize
