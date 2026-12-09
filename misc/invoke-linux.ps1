function Invoke-Linux {
   [CmdletBinding()]
   param(
      [Parameter(Mandatory)][string[]]$Computers,
      [Parameter(Mandatory)][string]$Script,
      [Parameter(Mandatory)][string]$KeyPath,
      [int]$ThrottleLimit = 32,
      [int]$ConnectTimeout = 10
   )

   $utf8  = [Text.UTF8Encoding]::new($false)
   $bytes = $utf8.GetBytes((($Script -replace "`r", "").TrimEnd() + "`n"))

   $queue   = [Collections.Generic.Queue[string]]::new([string[]]$Computers)
   $active  = [Collections.Generic.List[object]]::new()
   $results = [Collections.Generic.List[object]]::new()

   while ($queue.Count -or $active.Count) {

      # Start new ssh processes up to the throttle limit
      while ($queue.Count -and $active.Count -lt $ThrottleLimit) {
         $target = $queue.Dequeue()

         $psi = [Diagnostics.ProcessStartInfo]::new('ssh')
         $psi.Arguments = "-i `"$KeyPath`" -o BatchMode=yes -o StrictHostKeyChecking=no " +
         "-o UpdateHostKeys=no -o ConnectTimeout=$ConnectTimeout -q $target `"bash -s --`""
         $psi.UseShellExecute        = $false
         $psi.CreateNoWindow         = $true
         $psi.RedirectStandardInput  = $true
         $psi.RedirectStandardOutput = $true
         $psi.RedirectStandardError  = $true
         $psi.StandardOutputEncoding = $utf8
         $psi.StandardErrorEncoding  = $utf8

         $proc = [Diagnostics.Process]::Start($psi)

         # Begin reading BEFORE writing stdin so neither pipe can fill and deadlock
         $out = $proc.StandardOutput.ReadToEndAsync()
         $err = $proc.StandardError.ReadToEndAsync()

         $proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
         $proc.StandardInput.Close()

         $active.Add([pscustomobject]@{
               Target = $target
               Proc   = $proc
               Out    = $out
               Err    = $err
               Done   = [Threading.Tasks.Task]::WhenAll([Threading.Tasks.Task[]]@($out, $err))
            })
      }

      # Block (no polling) until at least one host has finished
      [void][Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($active.Done))

      foreach ($s in $active.ToArray()) {
         if ($s.Done.IsCompleted) {
            $s.Proc.WaitForExit()
            $results.Add([pscustomobject]@{
                  Target   = $s.Target
                  ExitCode = $s.Proc.ExitCode
                  StdOut   = $s.Out.Result
                  StdErr   = $s.Err.Result
               })
            $s.Proc.Dispose()
            [void]$active.Remove($s)
         }
      }
   }
   $results
}




