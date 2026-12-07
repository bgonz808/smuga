# Experiment 033, in the guest: a web server on this computer's own
# address only (127.0.0.1), that hands out the files of one folder and
# writes down every request: which file, which bytes of it were asked
# for, how many were sent. So that an update fetched from it shows what
# Windows asked for. Stops when asked for /stop.
param(
    [string] $Root = 'C:\smuga\msixlab\www',
    [int] $Port = 8099,
    [string] $LogFile = 'C:\smuga\msixlab\www.log'
)
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://127.0.0.1:$Port/")
$listener.Start()
'listening' | Set-Content $LogFile
while ($listener.IsListening) {
    $context = $listener.GetContext()
    $request, $response = $context.Request, $context.Response
    $name = [IO.Path]::GetFileName($request.Url.AbsolutePath)
    $range = $request.Headers['Range']
    $sent = 0
    $stop = $name -eq 'stop'
    try {
        $path = Join-Path $Root $name
        if ($stop) { $response.StatusCode = 200 }
        elseif (-not $name -or -not (Test-Path $path -PathType Leaf)) { $response.StatusCode = 404 }
        else {
            $bytes = [IO.File]::ReadAllBytes($path)
            $response.AddHeader('Accept-Ranges', 'bytes')
            $response.ContentType = if ($name -like '*.appinstaller') { 'application/appinstaller' } elseif ($name -like '*.msix') { 'application/msix' } else { 'application/octet-stream' }
            [int64] $from = 0
            [int64] $to = $bytes.Length - 1
            # One range, as "bytes=from-to", "bytes=from-" or "bytes=-last".
            if ($range -match '^bytes=(\d*)-(\d*)$' -and ($Matches[1] -ne '' -or $Matches[2] -ne '')) {
                if ($Matches[1] -eq '') { $from = [Math]::Max(0, $bytes.Length - [int64]$Matches[2]) }
                else { $from = [int64]$Matches[1]; if ($Matches[2] -ne '') { $to = [Math]::Min($to, [int64]$Matches[2]) } }
                $response.StatusCode = 206
                $response.AddHeader('Content-Range', "bytes $from-$to/$($bytes.Length)")
            }
            $count = $to - $from + 1
            $response.ContentLength64 = $count
            if ($request.HttpMethod -ne 'HEAD') { $response.OutputStream.Write($bytes, [int]$from, [int]$count); $sent = $count }
        }
    } catch { }
    "$($request.HttpMethod) $name range=[$range] status=$($response.StatusCode) sent=$sent by=[$($request.UserAgent)]" | Add-Content $LogFile
    try { $response.Close() } catch { }
    if ($stop) { break }
}
$listener.Stop()
