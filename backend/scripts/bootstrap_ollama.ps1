# 本地模型运行时初始化（Windows）
# 用法：
#   powershell -ExecutionPolicy Bypass -File backend/scripts/bootstrap_ollama.ps1 -CheckOnly
#   powershell -ExecutionPolicy Bypass -File backend/scripts/bootstrap_ollama.ps1
#   powershell -ExecutionPolicy Bypass -File backend/scripts/bootstrap_ollama.ps1 -Model qwen2.5:3b
#
# 说明：优先使用 PATH / 随包 backend/vendor/ollama/ollama.exe / 用户安装目录；
# 未安装时从 ollama.com 下载官方安装包并校验 Authenticode 签名后静默安装；
# 本脚本不下载非官方模型，不修改平台执行策略。

[CmdletBinding()]
param(
    [string]$Model = "qwen2.5:3b",
    [switch]$SkipModel,
    [switch]$CheckOnly,
    [string]$HostAddress = "127.0.0.1:11434"
)

$ErrorActionPreference = "Stop"
$BackendRoot = Split-Path $PSScriptRoot -Parent
$VendorExe = Join-Path $BackendRoot "vendor\ollama\ollama.exe"
$LogDir = Join-Path $BackendRoot "artifacts"
New-Item -ItemType Directory -Force $LogDir | Out-Null

function Find-Ollama {
    if ($env:OLLAMA_BINARY -and (Test-Path $env:OLLAMA_BINARY)) { return $env:OLLAMA_BINARY }
    if (Test-Path $VendorExe) { return $VendorExe }
    $cmd = Get-Command ollama -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $userExe = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
    if (Test-Path $userExe) { return $userExe }
    return $null
}

function Test-Ollama {
    try {
        $v = Invoke-RestMethod -Uri "http://$HostAddress/api/version" -TimeoutSec 3
        return $v.version
    } catch { return $null }
}

$exe = Find-Ollama
if (-not $exe) {
    if ($CheckOnly) {
        Write-Output "OLLAMA_INSTALLED=false"
        exit 1
    }
    $installer = Join-Path $LogDir "OllamaSetup.exe"
    Write-Output "Ollama 未安装，下载官方安装包：https://ollama.com/download/OllamaSetup.exe"
    Invoke-WebRequest -Uri "https://ollama.com/download/OllamaSetup.exe" -OutFile $installer -UseBasicParsing
    $sig = Get-AuthenticodeSignature $installer
    if ($sig.Status -ne "Valid") { throw "安装包签名校验失败：$($sig.Status)" }
    Start-Process -FilePath $installer -ArgumentList "/VERYSILENT", "/NORESTART" -Wait
    $exe = Find-Ollama
    if (-not $exe) { throw "Ollama 安装后仍未找到可执行文件" }
}

Write-Output "OLLAMA_BINARY=$exe"
$version = & $exe --version
Write-Output "OLLAMA_VERSION=$version"

$running = Test-Ollama
if (-not $running -and -not $CheckOnly) {
    $env:OLLAMA_HOST = $HostAddress
    $proc = Start-Process -FilePath $exe -ArgumentList "serve" -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $LogDir "ollama-serve.out") `
        -RedirectStandardError (Join-Path $LogDir "ollama-serve.err") -PassThru
    Write-Output "OLLAMA_SERVE_PID=$($proc.Id)"
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Seconds 1
        $running = Test-Ollama
        if ($running) { break }
    }
}

if (-not $running) {
    Write-Output "OLLAMA_RUNNING=false"
    if ($CheckOnly) { exit 1 }
    throw "Ollama 服务未在 http://$HostAddress 响应"
}
Write-Output "OLLAMA_RUNNING=true VERSION=$running"

if (-not $SkipModel -and -not $CheckOnly) {
    Write-Output "PULL_MODEL=$Model"
    & $exe pull $Model
    if ($LASTEXITCODE -ne 0) { throw "模型拉取失败：$Model" }
}

& $exe list
