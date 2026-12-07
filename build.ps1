$ErrorActionPreference = "Stop"
cargo build --release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
New-Item -ItemType Directory -Force build | Out-Null
Copy-Item artifacts\release\vmp-unpack.exe build\vmp-unpack.exe -Force
Write-Output "build\vmp-unpack.exe"
