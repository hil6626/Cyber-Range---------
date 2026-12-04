$ErrorActionPreference = "Stop"
$workspaceRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $workspaceRoot

function Test-TrackedClean {
    $status = @(& git status --porcelain --untracked-files=no)
    if ($LASTEXITCODE -ne 0) {
        throw "Unable to read Git status."
    }
    return ($status.Count -eq 0)
}

function Get-TrackedSignature {
    $diff = @(& git diff --binary HEAD --)
    if ($LASTEXITCODE -ne 0) {
        throw "Unable to calculate tracked changes."
    }

    $content = [string]::Join("`n", [string[]]$diff)
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($content)
        return [System.BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace("-", "")
    }
    finally {
        $sha256.Dispose()
    }
}

Write-Output "Auto-push watcher started."

while (-not (Test-TrackedClean)) {
    Write-Output "Waiting for existing tracked and staged changes to be cleared."
    Start-Sleep -Seconds 5
}

Write-Output "Auto-push watcher ready. Tracked changes will be committed and pushed after 120 seconds without further changes."
$lastSignature = Get-TrackedSignature
$pushAt = $null

while ($true) {
    $clean = Test-TrackedClean
    $signature = Get-TrackedSignature
    if ($signature -ne $lastSignature) {
        $lastSignature = $signature
        if ($clean) {
            $pushAt = $null
        }
        else {
            $pushAt = (Get-Date).AddSeconds(120)
            Write-Output "Tracked changes detected; the quiet-period timer has been reset."
        }
    }

    if ((-not $clean) -and ($null -ne $pushAt) -and ((Get-Date) -ge $pushAt)) {
        & git add -u -- .
        if ($LASTEXITCODE -ne 0) {
            throw "git add failed; automatic push watcher stopped."
        }

        & git add -A -- .vscode/tasks.json scripts/auto_push.ps1
        if ($LASTEXITCODE -ne 0) {
            throw "Unable to stage the auto-push configuration."
        }

        & git diff --cached --quiet --exit-code
        $diffExitCode = $LASTEXITCODE
        if ($diffExitCode -eq 1) {
            $commitMessage = "Auto-push: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
            & git commit -m $commitMessage
            if ($LASTEXITCODE -ne 0) {
                throw "git commit failed; automatic push watcher stopped."
            }

            & git push origin HEAD
            if ($LASTEXITCODE -ne 0) {
                throw "git push failed; the commit remains local and must be pushed manually."
            }

            Write-Output "Automatic commit and push completed."
        }
        elseif ($diffExitCode -ne 0) {
            throw "Unable to inspect staged changes."
        }

        $lastSignature = Get-TrackedSignature
        $pushAt = $null
    }

    Start-Sleep -Seconds 3
}
