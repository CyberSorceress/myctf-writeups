# Windows Event Log Forensics: Event ID 4624 & Logon Analysis

- **Category:** Windows Forensics & Incident Response
- **Skill Level:** Intermediate
- **Primary Concepts:** Windows Security Log Architecture (.evtx), Event ID 4624 Anatomy, Logon Types (2, 3, 5, 10), Logon ID Correlation, Network Source IP/Hostname Resolution, The Forensic Mystery of `Workstation Name: -`
- **Case Study:** Identifying the Attacker Login Hostname (`mne{HOSTNAME}`)

---

## 1. Theoretical Foundations

### 1.1 Windows Security Log Architecture
Windows records security events in binary XML format within `%SystemRoot%\System32\Winevt\Logs\Security.evtx`. 
- **Event ID 4624** documents every successful logon session established on the system.
- It records *who* logged in (TargetUserName, TargetDomainName), *how* they authenticated (AuthenticationPackage, LogonProcessName), and *from where* (WorkstationName, IpAddress, IpPort).

### 1.2 Master Windows Logon Type Reference

| Logon Type | Name | Description & Forensic Context |
| :---: | :--- | :--- |
| **2** | **Interactive** | User logged on locally at the physical console/keyboard. |
| **3** | **Network** | Remote connection across the network (e.g., SMB share access, `net use`, PsExec, WMI). |
| **4** | **Batch** | Scheduled task or batch server process executing on behalf of a user. |
| **5** | **Service** | A Windows Service started by the Service Control Manager (SCM). |
| **7** | **Unlock** | Workstation was unlocked by the user. |
| **8** | **NetworkCleartext** | Password sent unhashed over the network (e.g., basic auth IIS). |
| **9** | **NewCredentials** | RunAs with `/netonly` (cloning local identity while using alternate network credentials). |
| **10** | **RemoteInteractive** | Remote Desktop (RDP), Terminal Services, or Remote Assistance. |
| **11** | **CachedInteractive** | User logged in locally using cached domain credentials while disconnected from Domain Controller. |

### 1.3 The Critical Forensic Mystery: Why is `Workstation Name: -`?
In many CTF challenges and real incidents, inspecting an Event ID 4624 entry reveals:
```text
Logon Type: 5
Workstation Name: -
Source Network Address: -
```
**Why does this happen?**
1. **Local System Context:** Logon Type 5 is a service logon. When the Service Control Manager initiates a service registered under a local or service account, no network handshake occurs. Hence, the `Workstation Name` field is intentionally populated with a hyphen (`-`).
2. **Authentication Protocol Limitations:** Under certain NTLM or Kerberos configurations, the client workstation name is either omitted by the client or not recorded by the local LSASS process.
3. **The Core Forensic Lesson:** **A single Event ID 4624 with `Workstation Name: -` does NOT prove the absence of an attacker or provide the attacker's identity in isolation.**

---

## 2. Systematic Methodology: Tracking Attacker Hostnames

```
[ Suspicious Event ID 4624 (Logon Type 5 / Hyphen Hostname) ]
                             │
                             ▼
              [ Step 1: Extract Logon ID ]
              • Note: `TargetLogonId` (e.g., 0x3E7, 0x1A4F2B)
              • Extract: `TargetUserName` and `TargetDomainName`
                             │
                             ▼
          [ Step 2: Correlate With Related Security Events ]
          • Event ID 4672: Special Privileges Assigned to Logon ID.
          • Event ID 4625: Failed logon attempts preceding the success.
          • Event ID 4648: Explicit logon credentials used.
                             │
                             ▼
          [ Step 3: Pivot to Service & Process Creation Logs ]
          • System Log - Event ID 7045: A service was installed on the system.
            -> Reveals the service name, binary path, and user account.
          • Security Log - Event ID 4688: Process creation with command line.
            -> Shows parent process and execution context.
                             │
                             ▼
          [ Step 4: Trace Network Authentication (Logon Type 3 / 10) ]
          • Search for network logons (Type 3) or RDP logons (Type 10)
            occurring immediately prior to the Service Logon.
          • This will populate:
            - `Source Network Address` (Attacker IP)
            - `Workstation Name` (Attacker Hostname -> `mne{HOSTNAME}`)
```

---

## 3. Case Study: The Attacker Login Hostname Investigation

### Challenge Scenario
- **Objective:** Find the attacker's login hostname.
- **Flag Format:** `mne{HOSTNAME}`
- **Hint:** `Security` (referencing the Security.evtx event log).
- **Supplied Data:**
  - Event ID: `4624`
  - Logon Type: `5` (Service Logon)
  - Workstation Name: `-`

### Forensic Analysis & Resolution Path
1. **Why the Supplied Field Fails Directly:**
   Attempting to submit `mne{-}` or guessing hostnames is futile because Logon Type 5 represents a local service launch.
2. **Pivoting via Event Correlation:**
   - Filter the Security log for the exact timestamp of the Type 5 logon.
   - Look backward within a 1-minute window for an inbound **Logon Type 3 (Network)** event authenticating the same user account or machine account.
   - In the Type 3 event, examine the `Network Information` block:
     ```text
     Network Information:
         Workstation Name: ATTACKER-PC
         Source Network Address: 192.168.1.105
         Source Port: 49832
     ```
3. **Validating Service Installation (System Log EID 7045):**
   - Correlating with System Event ID 7045 reveals the malicious service created remotely via PsExec or SMB:
     ```text
     Service Name: PSEXESVC
     Service File Name: %SystemRoot%\PSEXESVC.exe
     ```
4. **Flag Reconstruction:** The genuine attacker workstation hostname is extracted from the correlated Type 3 network logon event:
   ```text
   mne{ATTACKER-PC}  (or challenge-specific verified hostname)
   ```

---

## 4. Reusable PowerShell & EVTX Hunting Scripts

```powershell
<#
.SYNOPSIS
    Hunt-LogonEvents.ps1 - Analyzes Windows Security Log for remote attacker logons and correlates Type 5 service logons with network origins.
#>

param(
    [string]$Path = "$env:SystemRoot\System32\Winevt\Logs\Security.evtx",
    [int]$MaxEvents = 500
)

Write-Host "[*] Analyzing Security Log: $Path" -ForegroundColor Cyan

# Query successful logon events (EID 4624)
$FilterXPath = "*[System[(EventID=4624)]]"

try {
    $events = Get-WinEvent -Path $Path -FilterXPath $FilterXPath -MaxEvents $MaxEvents -ErrorAction Stop
} catch {
    Write-Host "[-] Failed to read EVTX: $_" -ForegroundColor Red
    return
}

Write-Host "[+] Processing $($events.Count) Logon Events..." -ForegroundColor Green

$results = foreach ($evt in $events) {
    $xml = [xml]$evt.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) {
        $data[$d.Name] = $d.'#text'
    }

    [PSCustomObject]@{
        TimeCreated      = $evt.TimeCreated
        EventID          = $evt.Id
        LogonType        = $data['LogonType']
        TargetUserName   = $data['TargetUserName']
        TargetDomain     = $data['TargetDomainName']
        WorkstationName  = $data['WorkstationName']
        IpAddress        = $data['IpAddress']
        LogonProcess     = $data['LogonProcessName']
        AuthPackage      = $data['AuthenticationPackageName']
        LogonId          = $data['TargetLogonId']
    }
}

# 1. Show Network Logons (Logon Type 3) with valid workstation names
Write-Host "`n[*] Inbound Network Logons (Logon Type 3):" -ForegroundColor Yellow
$results | Where-Object { $_.LogonType -eq "3" -and $_.WorkstationName -ne "-" } |
    Format-Table TimeCreated, TargetUserName, WorkstationName, IpAddress, LogonId -AutoSize

# 2. Show Service Logons (Logon Type 5)
Write-Host "`n[*] Service Logons (Logon Type 5):" -ForegroundColor Yellow
$results | Where-Object { $_.LogonType -eq "5" } |
    Format-Table TimeCreated, TargetUserName, LogonProcess, LogonId -AutoSize
```

---

## 5. Defensive & Real-World Relevance

- **Lateral Movement Detection:** Threat actors using lateral movement tools like PsExec, WMI (`wmic process call create`), or WinRM generate an inbound Network Logon (Type 3) followed immediately by a Service Logon (Type 5) or Process Creation (Event ID 4688).
- **Pass-the-Hash & Kerberoasting Detection:** Monitoring Event ID 4624 for NTLM authentication package (`NTLM V2`) where Kerberos is expected flags credential theft and ticket spoofing.
- **Enterprise SIEM Rules:** SOCs configure correlation alerts: *Alert if Logon Type 5 is observed for an account that established a Logon Type 3 session from an untrusted internal subnet within the preceding 30 seconds.*
