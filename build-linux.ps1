# 交叉编译 Linux 版微信授权代理（仅输出裸二进制，不打压缩包）
# 用法（Windows PowerShell）：
#   .\build-linux.ps1                 # 使用 PATH 中的 go
#   .\build-linux.ps1 -GoExe "C:\go\bin\go.exe"
[CmdletBinding()]
param(
    [string]$GoExe = ""
)

$ErrorActionPreference = "Stop"

$serverRoot = $PSScriptRoot
$distRoot = Join-Path $serverRoot "dist"
$binaryName = "wechat-auth-proxy-linux-amd64"
$binaryPath = Join-Path $distRoot $binaryName

if ([string]::IsNullOrWhiteSpace($GoExe)) {
    $goCommand = Get-Command go -ErrorAction Stop
    $GoExe = $goCommand.Source
}
if (-not (Test-Path -LiteralPath $GoExe -PathType Leaf)) {
    throw "Go executable not found: $GoExe"
}

New-Item -ItemType Directory -Path $distRoot -Force | Out-Null
if (Test-Path -LiteralPath $binaryPath) {
    Remove-Item -LiteralPath $binaryPath -Force
}

$oldGoos = $env:GOOS
$oldGoarch = $env:GOARCH
$oldCgoEnabled = $env:CGO_ENABLED

try {
    $env:GOOS = "linux"
    $env:GOARCH = "amd64"
    $env:CGO_ENABLED = "0"

    Push-Location $serverRoot
    try {
        # 先整理依赖，确保 go.sum 与 go.mod 一致（依赖变更后首次构建会缺 go.sum 条目）
        Write-Host "Running go mod tidy..." -ForegroundColor DarkGray
        & $GoExe mod tidy
        if ($LASTEXITCODE -ne 0) {
            throw "go mod tidy failed with exit code $LASTEXITCODE"
        }

        $buildArgs = @(
            "build",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags=-s -w",
            "-o",
            $binaryPath,
            "."    # 本项目 main 包在仓库根目录
        )
        & $GoExe @buildArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Linux amd64 build failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }

    $size = [math]::Round((Get-Item -LiteralPath $binaryPath).Length / 1MB, 1)
    Write-Host "Linux x86_64 executable created: $binaryPath ($size MB)" -ForegroundColor Green
    Write-Host "Deploy: upload the binary, place config.yaml next to it (chmod 600), then run: ./wechat-auth-proxy" -ForegroundColor Cyan
}
finally {
    $env:GOOS = $oldGoos
    $env:GOARCH = $oldGoarch
    $env:CGO_ENABLED = $oldCgoEnabled
}