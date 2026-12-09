
function Test-IPRange {
   param([string]$IP)
   $i = ($IP -split '\.',4)[0..2] -join '.'

   $pings = 1..254 | %{
      $range = "$i.$_"
      $p = [System.Net.NetworkInformation.Ping]::new()
      [PSCustomObject]@{ IP = $range ; Ping = $p; Task = $p.SendPingAsync($range,1000)}
   }

   try {[void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$pings.Task)} catch {}

   foreach ($x in $pings) {
      if ($x.Task.Result.Status -eq 'Success') {[PSCustomObject]@{ Host = $x.IP}}
      $x.Ping.Dispose()
   }
}


function Test-Ports {
   param(
      [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
      [string[]]$ComputerName,
      [Parameter(Mandatory, Position = 1)][int]$Port,
      [int]$TimeoutMs = 1000,
      [int]$BatchSize = 256
   )

   begin   { $names = [System.Collections.Generic.List[string]]::new() }

   process { foreach ($t in $ComputerName) { $names.Add($t) } }

   end {
      for ($i = 0; $i -lt $names.Count; $i += $BatchSize) {
         $last  = [Math]::Min($i + $BatchSize, $names.Count) - 1
         $batch = foreach ($t in $names[$i..$last]) {
            $c = [System.Net.Sockets.TcpClient]::new()
            [PSCustomObject]@{ ComputerName = $t; Client = $c; Task = $c.ConnectAsync($t, $Port) }
         }

         try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($batch.Task), $TimeoutMs) } catch {}

         foreach ($x in $batch) {
            [PSCustomObject]@{
               ComputerName = $x.ComputerName
               Port         = $Port
               Open         = ($x.Task.Status -eq 'RanToCompletion' -and $x.Client.Connected)
            }
            $x.Client.Dispose()
         }
      }
   }
}


function Test-IPRange {
   param(
      [string]$IP,
      [switch]$ResolveName,
      [int]$Timeout = 1000
   )
   $base = ($IP -split '\.', 4)[0..2] -join '.'

   # Phase 1: parallel ping sweep
   $pings = 1..254 | ForEach-Object {
      $addr = "$base.$_"
      $p = [Net.NetworkInformation.Ping]::new()
      [pscustomobject]@{ IP = $addr; Ping = $p; Task = $p.SendPingAsync($addr, $Timeout) }
   }
   try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$pings.Task) } catch {}

   $alive = foreach ($x in $pings) {
      $up = $x.Task.Status -eq 'RanToCompletion' -and $x.Task.Result.Status -eq 'Success'
      $x.Ping.Dispose()
      if ($up) { $x.IP }
   }

   if (-not $ResolveName) {
      return $alive | ForEach-Object { [pscustomobject]@{ Host = $_ } }
   }

   # Phase 2: parallel reverse DNS for responders only
   $dns = $alive | ForEach-Object {
      [pscustomobject]@{ IP = $_; Task = [Net.Dns]::GetHostEntryAsync($_) }
   }
   try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($dns.Task)) } catch {}

   foreach ($d in $dns) {
      [pscustomobject]@{
         Host = $d.IP
         Name = if ($d.Task.Status -eq 'RanToCompletion') { $d.Task.Result.HostName }
      }
   }
}
