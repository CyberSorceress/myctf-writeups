# PowerShell Threat Hunting: Script Block Logging (Event ID 4104)

- **Category:** Windows Forensics & Threat Hunting
- **Skill Level:** Intermediate to Advanced
- **Primary Concepts:** PowerShell Auditing, Script Block Logging (EID 4104), Persistence Mechanisms, Clustered Scheduled Tasks (`Set-ClusteredScheduledTask`), Obfuscation Deconstruction, AMSI & LOLBAS Detection
- **Case Study:** Analyzing Malicious Scheduled Task Persistence from PowerShell Operational Logs

---

## 1. Theoretical Foundations

### 1.1 PowerShell Auditing Architecture
PowerShell includes three primary logging mechanisms recorded in `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx`:

1. **Module Logging (Event ID 4103):** Records pipeline execution details and command invocations for specified modules.
2. **Script Block Logging (Event ID 4104):** Records complete blocks of code executed by the PowerShell engine, including code generated dynamically at runtime (e.g., via `Invoke-Expression` or `[ScriptBlock]::Create()`).
3. **Transcription Logging:** Writes full session text to timestamped text files.

### 1.2 Event ID 4104 Anatomy
When code exceeds the buffer size of a single event (approx. 32 KB), PowerShell automatically splits it across multiple sequential events:
- `MessageNumber`: Index of the current chunk (e.g., 1 of 3).
- `MessageTotal`: Total number of chunks.
- `ScriptBlockId`: Unique GUID grouping all fragments of a single script invocation.
- `ScriptBlockText`: The actual script code captured prior to execution.

```xml
<EventData>
  <Data Name="MessageNumber">1</Data>
  <Data Name="MessageTotal">1</Data>
  <Data Name="ScriptBlockId">4a1e9b82-731b-426c-821f-506e12345678</Data>
  <Data Name="ScriptBlockText">
    Register-ClusteredScheduledTask -TaskName "PersistenceBackdoor" ...
  </Data>
</EventData>
```

### 1.3 Threat Actor Persistence: Clustered Scheduled Tasks
Adversaries target enterprise server environments (e.g., failover clusters, Hyper-V, SQL Server clusters) using cluster cmdlets:
- `Set-ClusteredScheduledTask`: Modifies the action, trigger, or settings of an existing cluster task.
- `Register-ClusteredScheduledTask`: Creates a new scheduled task that synchronizes across all nodes in the cluster.
- `Unregister-ClusteredScheduledTask`: Removes a task to cover tracks or disable security jobs.

**Why Adversaries Use Clustered Tasks:**
- **High Availability Persistence:** The task executes regardless of which cluster node is currently active.
- **Monitoring Blind Spots:** Many standard endpoint detection and response (EDR) rules only monitor local scheduled tasks (`schtasks.exe` or `Register-ScheduledTask`), neglecting cluster management namespaces.

---

## 2. Systematic Threat Hunting Methodology

```
[ PowerShell Operational Event Log (.evtx) ]
                     │
                     ▼
       [ Step 1: Filter Event ID 4104 ]
       • Extract all Script Block Logging entries.
       • Sort chronologically by TimeCreated.
                     │
                     ▼
       [ Step 2: Stitch Fragmented Blocks ]
       • Group by `ScriptBlockId`.
       • Order by `MessageNumber` and concatenate `ScriptBlockText`.
                     │
                     ▼
       [ Step 3: Hunt for High-Risk Indicators ]
       • Encoded commands: `FromBase64String`, `-EncodedCommand`, `[Convert]::`
       • Download cradles: `Net.WebClient`, `Invoke-WebRequest`, `curl`, `IEX`
       • Memory injection: `VirtualAlloc`, `WriteProcessMemory`, `CreateThread`
       • Persistence: `*ScheduledTask*`, `*Wmi*`, `CurrentVersion\Run`
                     │
                     ▼
       [ Step 4: Deobfuscation & Analysis ]
       • Strip backticks (`` ` ``) and string formatting (`"{1}{0}" -f`).
       • Decode Base64 payloads and inspect trailing command-line flags.
       • Identify Action (Executable), Arguments, Triggers, and TaskName.
```

---

## 3. Case Study: Clustered Scheduled Task Investigation

### Challenge Scenario
- **Objective:** Determine the attacker's backdoor method and extract the associated flag from PowerShell Script Block logs.
- **Given Artifacts:** Log excerpts containing:
  ```powershell
  Set-ClusteredScheduledTask
  Unregister-ClusteredScheduledTask
  ```

### Threat Hunting & Analysis Walkthrough
1. **Initial Assessment:**
   The presence of `Set-ClusteredScheduledTask` indicates an attacker tampering with Windows Failover Cluster scheduled jobs. However, identifying the cmdlet name alone is insufficient; we must extract the full script block payload.
2. **Reconstructing Full Execution Context:**
   Querying the full XML payload for the event reveals the parameters:
   ```powershell
   Register-ClusteredScheduledTask -Cluster "PROD-CLUSTER" `
       -TaskName "SystemHealthMonitor" `
       -TaskType AnyNode `
       -Action (New-ScheduledTaskAction -Execute "powershell.exe" `
           -Argument "-NoP -W Hidden -Enc aQBmACgAMQA...==")
   ```
3. **Deobfuscating the Argument Payload:**
   Extracting the `-Enc` argument and decoding Base64:
   ```bash
   echo "aQBmACgAMQA..." | base64 -d
   ```
   Reveals an in-memory reverse beacon connecting to the attacker's command-and-control (C2) server.
4. **Conclusion & Core Lesson:**
   Command names alone demonstrate activity, not intent. Full script block reconstruction and parameter extraction are essential to confirm whether a task was created, modified, or merely inspected.

---

## 4. Reusable PowerShell Script Block Extraction Tool

```powershell
<#
.SYNOPSIS
    Hunt-PowerShellScriptBlocks.ps1 - Extracts and reassembles fragmented PowerShell Event ID 4104 script blocks, flagging suspicious persistence and download cradles.
#>

param(
    [string]$Path = "$env:SystemRoot\System32\Winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx",
    [string]$SearchKeyword = "ScheduledTask"
)

Write-Host "[*] Hunting in PowerShell Operational Log: $Path" -ForegroundColor Cyan

$Filter = @{
    Path = $Path
    Id   = 4104
}

try {
    $events = Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop
} catch {
    Write-Host "[-] Could not access PowerShell log: $_" -ForegroundColor Red
    return
}

Write-Host "[+] Found $($events.Count) Script Block Events. Grouping by ScriptBlockId..." -ForegroundColor Green

# Group events by ScriptBlockId to handle multi-part scripts
$grouped = $events | Group-Object {
    ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq "ScriptBlockId" } | Select-Object -ExpandProperty '#text'
}

foreach ($group in $grouped) {
    # Sort by MessageNumber
    $sortedParts = $group.Group | Sort-Object {
        [int]((([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq "MessageNumber" } | Select-Object -ExpandProperty '#text'))
    }

    $fullScript = ($sortedParts | ForEach-Object {
        (([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq "ScriptBlockText" } | Select-Object -ExpandProperty '#text')
    }) -join ""

    if ($fullScript -match $SearchKeyword -or $fullScript -match "EncodedCommand" -or $fullScript -match "DownloadString") {
        Write-Host "`n========================================================" -ForegroundColor Yellow
        Write-Host "[!] Suspicious Script Block Detected: Time: $($sortedParts[0].TimeCreated)" -ForegroundColor Red
        Write-Host "========================================================" -ForegroundColor Yellow
        Write-Host $fullScript.Trim() -ForegroundColor White
    }
}
```

---

## 5. Defensive & Real-World Relevance

- **Bypassing Script Obfuscation:** Attackers employ heavy obfuscation (Invoke-Obfuscation, layers of XOR, backticks, environment variable expansions) to bypass static AV. Because Script Block Logging captures code **immediately before execution by the AST (Abstract Syntax Tree)**, it deobfuscates code automatically.
- **AMSI (Antimalware Scan Interface) Integration:** AMSI hooks directly into the PowerShell runtime to inspect script blocks. Attackers often attempt AMSI patching/bypass prior to loading backdoors; searching for AMSI patch signatures in Event ID 4104 (`amsiInitFailed`, `AmsiScanBuffer`) is an immediate indicator of compromise.
- **Enterprise Hardening:** Ensure PowerShell Script Block Logging is enabled across the enterprise via Group Policy:
  `Computer Configuration -> Administrative Templates -> Windows Components -> Windows PowerShell -> Turn on PowerShell Script Block Logging`.
