# Local real HTTP probe: health -> login -> closed-loop read-only endpoints
$ErrorActionPreference = "Stop"
$base = "http://127.0.0.1:8000/api/v1"
$results = @()

function Record($name, $code, $note) {
    $script:results += [pscustomobject]@{ Endpoint = $name; HTTP = $code; Note = $note }
}

try {
    $ready = Invoke-RestMethod "http://127.0.0.1:8000/health/ready" -TimeoutSec 10
    Record "/health/ready" 200 ($ready | ConvertTo-Json -Compress)
} catch { Record "/health/ready" 0 $_.Exception.Message }

try {
    $login = Invoke-RestMethod -Method Post -Uri "$base/auth/login" -ContentType "application/json" `
        -Body '{"username":"admin","password":"Admin@123456"}' -TimeoutSec 10
    $token = $login.data.access_token
    Record "POST /auth/login" 200 "token=$($token.Substring(0,12))..."
} catch { Record "POST /auth/login" 0 $_.Exception.Message; exit 1 }

$h = @{ Authorization = "Bearer $token" }

$gets = @(
    "/auth/me",
    "/assets",
    "/blue/risks",
    "/blue/remediations",
    "/blue/retests",
    "/red/assets/profiles",
    "/tools",
    "/agents/plans",
    "/knowledge/extraction-prompt",
    "/assets/topology",
    "/red/attack-graph"
)

foreach ($e in $gets) {
    try {
        $r = Invoke-RestMethod "$base$e" -Headers $h -TimeoutSec 10
        $data = $r.data
        if ($null -eq $data) { $note = "data=null" }
        elseif ($data -is [System.Collections.IEnumerable] -and -not ($data -is [string])) {
            $note = "items=$(@($data).Count)"
        } else { $note = "keys=$(@($data.PSObject.Properties.Name) -join ',')" }
        Record "GET $e" 200 $note
    } catch {
        $code = 0
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        Record "GET $e" $code $_.Exception.Message
    }
}

try {
    $body = '{"query":"login and access control","page":1,"page_size":5}'
    $r = Invoke-RestMethod -Method Post -Uri "$base/knowledge/source-search" -Headers $h `
        -ContentType "application/json" -Body $body -TimeoutSec 10
    Record "POST /knowledge/source-search" 200 "items=$(@($r.data.items).Count)"
} catch {
    $code = 0; if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
    Record "POST /knowledge/source-search" $code $_.Exception.Message
}

try {
    $planner = Invoke-RestMethod "$base/agents/plans" -Headers $h -TimeoutSec 10
    $list = @($planner.data)
    if ($list.Count -gt 0) {
        $planId = $list[0].plan_id
        $q = Invoke-RestMethod "$base/agents/plans/$planId/queue" -Headers $h -TimeoutSec 10
        $groups = @($q.data.queue_groups)
        $totalTasks = ($groups | ForEach-Object { @($_.tasks).Count } | Measure-Object -Sum).Sum
        Record "GET /agents/plans/{id}/queue" 200 "plan=$planId groups=$($groups.Count) tasks=$totalTasks"
    } else {
        Record "GET /agents/plans/{id}/queue" 204 "no plan to test"
    }
} catch {
    $code = 0; if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
    Record "GET /agents/plans/{id}/queue" $code $_.Exception.Message
}

$results | Format-Table -AutoSize | Out-String -Width 200
$pass = ($results | Where-Object { $_.HTTP -eq 200 }).Count
"PASS=$pass / TOTAL=$($results.Count)"
