# Times winhand on the example window, as its answers report it. Start packing-list.ps1 first.
$winhand = 'C:\ProgramData\winhand\winhand.exe'
$window = '"window":{"title":"Packing list"}'
$box = '"target":{"by":"locator","name":"Headlamp"}'
$cases = [ordered]@{
    'read the window'                  = "{`"method`":`"observe`",$window}"
    'press a box'                      = "{`"method`":`"act`",$window,$box,`"kind`":{`"action`":`"invoke`"}}"
    'capture the window'               = "{`"method`":`"capture`",$window}"
    'press a box, wait for rest, read' = "{`"method`":`"batch`",$window,`"steps`":[{`"step`":`"act`",$box,`"kind`":{`"action`":`"invoke`"}},{`"step`":`"wait`",`"condition`":{`"kind`":`"stable`"}},{`"step`":`"observe`"}]}"
}
foreach ($case in $cases.GetEnumerator()) {
    $daemon = @(); $whole = @()
    foreach ($i in 1..20) {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $reply = $case.Value | & $winhand call --op - | ConvertFrom-Json
        $whole += $clock.ElapsedMilliseconds
        if (-not $reply.ok) { throw $reply.error.message }
        $daemon += $reply.elapsed_ms
    }
    '{0}: median {1} ms in the daemon, {2} ms with the command line' -f $case.Key, ($daemon | Sort-Object)[10], ($whole | Sort-Object)[10]
}
