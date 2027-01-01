# PRISM Windows installer (downloads prism.exe + prism-desktop.exe from latest GitHub Release)
$ErrorActionPreference = "Stop"
$Repo = "cokovali10-sketch/PRISM"
$InstallDir = Join-Path $env:LOCALAPPDATA "PRISM"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
$Tag = $Release.tag_name
Write-Host "Installing PRISM $Tag into $InstallDir ..."

$Targets = @{
    "prism-windows-x86_64.exe"         = "prism.exe"
    "prism-desktop-windows-x86_64.exe" = "prism-desktop.exe"
}

foreach ($AssetName in $Targets.Keys) {
    $Asset = $Release.assets | Where-Object { $_.name -eq $AssetName }
    if ($Asset) {
        $OutFile = Join-Path $InstallDir $Targets[$AssetName]
        Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $OutFile
        Write-Host "  Downloaded $OutFile"
    }
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
    Write-Host "Added $InstallDir to User PATH (restart terminal to use 'prism')."
}
Write-Host "Done! Run 'prism version' or launch 'prism-desktop.exe'."
