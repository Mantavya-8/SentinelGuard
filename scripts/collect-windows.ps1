param(
    [ValidateSet('Security','System','Application','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Sysmon/Operational')]
    [string]$Channel = 'System',
    [string]$Evtx,
    [string]$Destination,
    [ValidateRange(1,500)][int]$Maximum = 500,
    [ValidateRange(1,65535)][int]$Port = 8080
)
$ErrorActionPreference = 'Stop'
if (-not $Destination -and -not $env:SENTINELGUARD_INGEST_TOKEN) { throw 'Set the ingestion token or specify Destination.' }
$filter = if ($Evtx) { @{Path = (Resolve-Path -LiteralPath $Evtx).Path} } else { @{LogName = $Channel} }
$events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $Maximum | Sort-Object RecordId | ForEach-Object {
    $event = $_
    $xml = [xml]$event.ToXml()
    $record = @{
        Id=$event.Id; RecordId=$event.RecordId; LogName=$event.LogName;
        MachineName=$event.MachineName; TimeCreated=$event.TimeCreated.ToUniversalTime().ToString('o');
        Provider=$event.ProviderName; Message=$event.Message;
    }
    foreach ($field in $xml.Event.EventData.Data) {
        if ($field.Name -and -not $record.ContainsKey([string]$field.Name)) {
            $record[[string]$field.Name] = [string]$field.'#text'
        }
    }
    $record
})
if ($Destination) {
    $events | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 5 -Compress } |
        Set-Content -LiteralPath $Destination -Encoding utf8
} else {
    $name = $Channel -replace '[^A-Za-z0-9_.:-]', '-'
    for ($i=0; $i -lt $events.Count; $i+=10) {
        $end = [Math]::Min($events.Count-1,$i+9)
        $batch = ConvertTo-Json -InputObject @{source=$name; events=@($events[$i..$end])} -Depth 6 -Compress
        Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$Port/api/v1/ingest" -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($batch)) -Headers @{Authorization="Bearer $env:SENTINELGUARD_INGEST_TOKEN"}
    }
}
