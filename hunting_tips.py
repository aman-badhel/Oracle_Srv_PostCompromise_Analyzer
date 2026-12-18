"""
What to search for, by hand, to find each subtype of the impact assessment outside the daily hunt.

  LAKE    searches in the Sophos Data Lake: the table, then what to filter on. Tables and columns are those confirmed in
          docs/workflow.md and the descendant hunt's queries:
            process_activity_iceberg     name, cmdline, path, parent_name, username, sha256   (process starts only)
            service_activity_iceberg     service_name, service_path, service_account, service_start_type_name
            scheduled_task_activity_iceberg   task_name, task_content
            authentication_activity_iceberg   username, logon_type, remote_address
            network_activity_iceberg / url_activity_iceberg   outbound connections and URLs (may be empty for some customers)
            file_activity_iceberg / xdr_mtr_file_activity_iceberg   file writes (often unpopulated)
            runtime_activity_iceberg     technique_type (runtime techniques)
            mdr_ioc_base_data            the detections and protection hits
  EVENTS  searches in the Windows event journals on the server (or a domain controller, where it says so): the log, the event
          ID, then what it shows. Many need auditing switched on: Security 4688 needs command-line auditing, PowerShell 4104
          needs script block logging, Security 4663 and 4657 need an audit rule (SACL) on the object, and the Sysmon IDs need
          Sysmon installed. A journal that is not on is a gap in what can be found, not proof that nothing happened.
          Oracle site logs are not an event journal, but are listed where they are the best evidence.

The keys are those of impact.py: (activity, None) for an activity that is one row and the fallback for the rest of its kinds,
(activity, MITRE technique) for a kind, (activity, name) for a method. Hand-written; edit here.
"""

# The lines that every subtype shares are not repeated in each entry: every attacker command ran under oracle.exe, so
#   process_activity_iceberg: parent_name = 'oracle.exe', or a process whose ancestors include oracle.exe (sophos_pid and parent_sophos_pid in runtime_activity_iceberg walk the chain)
# is where a search starts, and the hits on the same endpoint in mdr_ioc_base_data are the first check.

TIPS = {
    # ------------------------------------------------------------------ Probing and recon
    ("exploit_probe", None): {
        "lake": [
            "process_activity_iceberg: parent_name = 'oracle.exe' and name in ('cmd.exe','powershell.exe') with a cmdline that only echoes a marker, adds numbers (set /a) or writes a small file to %TEMP% (>*.out, >*.err)",
            "runtime_activity_iceberg: technique_type = 'process_web_server_descendant' with web_server = 'iis' (how the intrusion set is found)",
        ],
        "events": [
            "Application / ASP.NET 4.0.30319.0 / 1309: unhandled exception in the site, which includes ViewState and deserialization failures from exploit attempts",
            "Application / Application Error 1000 and .NET Runtime 1026: oracle.exe crashed, often a failed exploit",
            "Security 4688 or Sysmon 1: cmd.exe or powershell.exe started by oracle.exe",
            "Oracle site logs (not a journal): POSTs with a very long __VIEWSTATE or a large body to one .aspx from one IP, shortly before the first child process of oracle.exe",
        ],
    },
    ("recon", None): {
        "lake": [
            "process_activity_iceberg: parent_name = 'oracle.exe' (or cmd.exe under it) and name in ('whoami.exe','hostname.exe','ipconfig.exe','systeminfo.exe','net.exe','net1.exe','tasklist.exe','quser.exe','netstat.exe','arp.exe','nslookup.exe')",
            "Several different commands from the same server within a few minutes is a person or a kit; group by endpoint_id and a 10-minute bucket",
        ],
        "events": [
            "Security 4688 or Sysmon 1: the same programs, with the parent process",
            "Security 4798 and 4799: a user's local groups, or a local group's members, were enumerated (net localgroup, whoami /groups)",
            "PowerShell / Operational 4104: script blocks that call Get-WmiObject, Get-NetIPConfiguration or [Environment]::",
        ],
    },
    ("recon_burst", None): {
        "lake": [
            "process_activity_iceberg: three or more different recon commands (see Recon) on one endpoint_id within 10 minutes, descended from oracle.exe",
        ],
        "events": [
            "Security 4688 or Sysmon 1: a run of whoami, ipconfig, net and systeminfo started within a few minutes by the same parent",
            "Security 4798 and 4799 in the same minutes",
        ],
    },
    ("internal_discovery", None): {
        "lake": [
            "process_activity_iceberg: cmdline matching 'nltest /dom', 'dsquery', 'net group \"domain admins\" /domain', 'net view /domain', 'setspn', 'adfind', 'Get-AD(User|Group|Computer)'",
            "authentication_activity_iceberg: logons to a domain controller from the Oracle database server's host, in the same window",
        ],
        "events": [
            "Security 4688 or Sysmon 1: nltest.exe, dsquery.exe, setspn.exe, net.exe with /domain",
            "On a domain controller: Security 4768 and 4769 (Kerberos tickets; 4769 with a service ticket encryption type of 0x17 for many service names is Kerberoasting), 4776 (NTLM validation) from the Oracle database server",
            "PowerShell / Operational 4104: script blocks using the ActiveDirectory module or [adsisearcher]",
            "Sysmon 3: LDAP (389, 636, 3268) connections from a child of oracle.exe",
        ],
    },
    # ------------------------------------------------------------------ Getting in
    ("payload_download", None): {
        "lake": [
            "process_activity_iceberg: cmdline matching 'certutil.*urlcache', 'bitsadmin.*transfer', 'curl.* -o', 'Invoke-WebRequest', 'DownloadFile', 'Start-BitsTransfer' from a child of oracle.exe, writing to Temp, Public, ProgramData or the site folder",
            "url_activity_iceberg and network_activity_iceberg: outbound requests from cmd.exe, powershell.exe, curl.exe or certutil.exe on the server to a bare IP address or a rare domain",
            "Pivot across customers on the download URL, IP or file name",
        ],
        "events": [
            "Bits-Client / Operational 3 (job created), 59 and 60 (transfer started and stopped): the URL of a BITS download",
            "PowerShell / Operational 4104: script blocks with DownloadFile, DownloadString or Invoke-WebRequest; 4103 for module logging",
            "Sysmon 11 (file created in a staging folder), 3 (outbound connection), 22 (DNS query for the host)",
            "Security 4688 or Sysmon 1: the downloading command with its parent",
            "Windows Defender / Operational 1116 and 1117: the downloaded file was detected, or blocked",
        ],
    },
    ("payload_run", None): {
        "lake": [
            "process_activity_iceberg: cmdline with 'iex', 'Invoke-Expression', 'DownloadString', '-enc', or mshta, rundll32, msiexec, regsvr32 with an http(s) URL, started by oracle.exe, cmd.exe or powershell.exe",
            "process_activity_iceberg: path in Temp, Public, ProgramData or PerfLogs started by a shell that oracle.exe started",
            "runtime_activity_iceberg: technique_type in ('process_download_ingress','process_spawn_powershell','network_fresh_ip') on the same sophos_pid",
        ],
        "events": [
            "PowerShell / Operational 4104: the decoded script block of an encoded or download-and-run command",
            "Sysmon 1 and 3: the process, its hashes, and its first outbound connection",
            "Application / MsiInstaller 11707 and 1033: a package installed silently (msiexec)",
            "AppLocker / EXE and DLL 8002, 8003, 8004: a program allowed, or would be blocked, from a staging folder (if AppLocker is on)",
            "Windows Defender / Operational 1116 and 1117: the payload was detected, or blocked",
        ],
    },
    ("dropped_binary", None): {
        "lake": [
            "process_activity_iceberg: path in ('\\windows\\temp\\', '\\users\\public\\', '\\programdata\\', '\\perflogs\\', '\\appdata\\local\\temp\\', '$recycle.bin') and parent_name in ('cmd.exe','powershell.exe','oracle.exe')",
            "process_activity_iceberg: group by sha256: a program seen at no more than two customers is a dropped tool, not an application",
            "runtime_activity_iceberg: network_c2_open_socket or network_c2_beacon on the same sophos_pid",
        ],
        "events": [
            "Sysmon 1 (hashes, signature), 11 (the file was created), 7 (unsigned image loads), 3 (outbound connections from it)",
            "Security 4688: the new process name, with its path and parent",
            "AppLocker 8003, 8004 and Code Integrity 3033, 3077: an unsigned program run or blocked (if those are on)",
            "Windows Defender / Operational 1116 and 1117",
        ],
    },
    ("webshell_placement", None): {
        "lake": [
            "process_activity_iceberg: cmdline that writes or fetches a '.aspx', '.ashx', '.asmx' or '.asp' file (echo >, copy, curl -o, certutil -urlcache) into a site folder under inetpub or a web root, started under oracle.exe",
            "file_activity_iceberg and xdr_mtr_file_activity_iceberg (if populated): new .aspx, .ashx, .asmx or .config files whose path is under the site folders and whose writer is oracle.exe or a child of it",
            "mdr_ioc_base_data: web shell / OS command injection detections on the endpoint, and the same file name at other customers",
        ],
        "events": [
            "Sysmon 11: FileCreate with a TargetFilename ending .aspx, .ashx or .asmx in a web root; 15 for a download stream",
            "Security 4663 (WriteData) and 4656 on the web root: needs an audit rule (SACL) on the site folder",
            "Oracle site logs (not a journal): the first request to a new .aspx, from one IP, a POST with a small response; then repeated requests to it",
            "Windows Defender / Operational 1116: a web shell / OS command injection detection (Backdoor:ASP or Trojan:ASP families)",
        ],
    },
    ("in_memory_code", None): {
        "lake": [
            "runtime_activity_iceberg: technique_type in ('amsi_scan_detection','amsi_scan') with process_name = 'oracle.exe'; the VDL detection is the identity in the event data",
            "mdr_ioc_base_data: AmsiGuard hits where the process is oracle.exe, on the endpoint",
            "process_activity_iceberg: csc.exe or vbc.exe started by oracle.exe (a runtime-compiled web shell / OS command injection)",
        ],
        "events": [
            "Sysmon 7: System.Management.Automation.dll or clrjit loaded into oracle.exe (PowerShell or .NET code run inside the worker)",
            "Sysmon 11: a new DLL under 'Temporary ASP.NET Files' in the Framework folder, or a compiler output in %TEMP%",
            "Sysmon 1: csc.exe or vbc.exe with parent oracle.exe",
            "Application / ASP.NET 1309 around the same time, and Windows Defender / Operational 1116 for an AMSI detection",
        ],
    },
    ("c2_beacon", None): {
        "lake": [
            "runtime_activity_iceberg: technique_type in ('network_c2_beacon','network_c2_open_socket','network_fresh_ip') for a process under oracle.exe or in a staging folder",
            "network_activity_iceberg: one process connecting to the same destination at regular intervals (group by destination, count by hour)",
            "url_activity_iceberg: repeated requests to the same host or path from powershell.exe or a dropped program",
        ],
        "events": [
            "Sysmon 3: outbound connections from one image to one destination at a steady interval; Sysmon 22 for its DNS name",
            "Security 5156 (Filtering Platform: connection allowed) with the application path, if that audit is on",
            "DNS Client / Operational 3008: DNS queries made by the process (the name of the C2)",
            "PowerShell / Operational 4104: a loop of Start-Sleep with Invoke-WebRequest or WebClient",
        ],
    },
    # ------------------------------------------------------------------ Maintaining access
    ("persistence", "T1053.005"): {
        "lake": [
            "scheduled_task_activity_iceberg: task_content whose command points to Temp, ProgramData, Public or AppData, or runs powershell -enc or cmd /c; a random task_name",
            "process_activity_iceberg: schtasks.exe with /create, or powershell with Register-ScheduledTask, started under oracle.exe",
        ],
        "events": [
            "Security 4698 (task created), 4699 (deleted), 4700 and 4701 (enabled and disabled), 4702 (updated): the task XML is in the event",
            "Task Scheduler / Operational 106 (registered), 140 (updated), 141 (deleted), 200 and 201 (action started and finished)",
            "Sysmon 1: schtasks.exe with its parent; the task file in C:\\Windows\\System32\\Tasks",
        ],
    },
    ("persistence", "T1543.003"): {
        "lake": [
            "service_activity_iceberg: service_path in Temp, ProgramData, Public or AppData, or a cmd /c or powershell command line; service_account LocalSystem; an automatic start type; a new service_name",
            "process_activity_iceberg: sc.exe with 'create', or powershell with New-Service, started under oracle.exe",
        ],
        "events": [
            "System 7045: a service was installed (name, image path, account, start type)",
            "Security 4697: a service was installed on the system",
            "System 7040 (start type changed), 7036 (service entered the running state)",
            "Sysmon 13: a value set under HKLM\\SYSTEM\\CurrentControlSet\\Services\\*\\ImagePath",
        ],
    },
    ("persistence", "T1547.001"): {
        "lake": [
            "process_activity_iceberg: reg.exe with 'add' and '\\CurrentVersion\\Run' (or RunOnce), or powershell with Set-ItemProperty or New-ItemProperty on a Run key",
        ],
        "events": [
            "Sysmon 12, 13 and 14: a registry value set under HKLM or HKCU \\Software\\Microsoft\\Windows\\CurrentVersion\\Run or RunOnce",
            "Security 4657: a registry value was modified (needs an audit rule on the key)",
            "Security 4688 or Sysmon 1: reg.exe add",
        ],
    },
    ("persistence", None): {
        "lake": [
            "scheduled_task_activity_iceberg and service_activity_iceberg: tasks and services created in the window whose command points to a staging folder",
            "process_activity_iceberg: schtasks, sc create, reg add ...\\Run started under oracle.exe",
        ],
        "events": [
            "Security 4698 and 4697; System 7045; Task Scheduler / Operational 106; Sysmon 13",
        ],
    },
    ("account_creation", None): {
        "lake": [
            "process_activity_iceberg: 'net user <name> <password> /add', 'net localgroup administrators <name> /add', 'net localgroup \"remote desktop users\" ... /add', powershell New-LocalUser or Add-LocalGroupMember",
            "authentication_activity_iceberg: the new username's first logons, and logon_type 10 (remote desktop) from a public remote_address",
        ],
        "events": [
            "Security 4720 (account created), 4722 (enabled), 4724 (password reset), 4738 (account changed)",
            "Security 4732 (member added to a local group such as Administrators or Remote Desktop Users); on a domain controller 4728 and 4756",
            "Security 4624 (logon) by the new account, logon types 3 and 10; Remote Connection Manager 1149 for its Remote Desktop sign-in",
            "Security 4688 or Sysmon 1: net.exe or net1.exe with /add",
        ],
    },
    ("tunnel", None): {
        "lake": [
            "process_activity_iceberg: name or cmdline for ngrok, chisel, frpc, plink, 'ssh -R', cloudflared, ligolo, anydesk, rustdesk, pinggy, started from Temp, ProgramData or Public",
            "service_activity_iceberg: a new service for the tool, or for OpenSSH (sshd)",
            "network_activity_iceberg and url_activity_iceberg: outbound connections from that process to the tool's relay hosts",
        ],
        "events": [
            "Sysmon 1, 3 and 22: the tool starting, connecting out and resolving its relay name",
            "System 7045 or Security 4697: a service installed for the tool or for sshd",
            "OpenSSH / Operational 4: sshd accepted a connection; Windows Firewall With Advanced Security 2004: a rule was added for port 22 or 3389",
            "Remote Connection Manager / Operational 1149 or Security 4624 type 10 where the source is 127.0.0.1 or ::1: Remote Desktop through a tunnel",
        ],
    },
    # ------------------------------------------------------------------ Escalating privileges
    ("privilege_escalation_tool", None): {
        "lake": [
            "process_activity_iceberg: a process running as 'NT AUTHORITY\\SYSTEM' whose ancestors include oracle.exe",
            "process_activity_iceberg: name or cmdline for godpotato, juicypotato, roguepotato, sweetpotato, efspotato, badpotato, printspoofer, spoolfix",
            "runtime_activity_iceberg: technique_type = 'process_service_token_to_system'",
            "mdr_ioc_base_data: ATK/GPotato, ATK/PrintSpoo, ATK/EfsPotato and other potato detections",
        ],
        "events": [
            "Sysmon 1: User = NT AUTHORITY\\SYSTEM with a parent of oracle.exe, cmd.exe or powershell.exe",
            "Sysmon 17 and 18: a named pipe created and connected to, with a random or spoolss-like name",
            "Security 4624 type 3 for SYSTEM from ::1 or 127.0.0.1 (the coerced local connection), then 4688 for the new SYSTEM process",
            "Windows Defender / Operational 1116: HackTool:Win32/GodPotato or PrintSpoofer",
        ],
    },
    ("privilege_escalation_tool", "DCOM Abuse"): {
        "lake": [
            "process_activity_iceberg: name or cmdline for godpotato, juicypotato, roguepotato, gpotato, with '-cmd', run as the app-pool user",
            "mdr_ioc_base_data: ATK/GPotato and similar detections on the endpoint",
        ],
        "events": [
            "Sysmon 1: a SYSTEM child of the app pool's process; Sysmon 17 and 18 for the pipe the tool creates",
            "Security 4624 type 3 for SYSTEM from the local machine, within seconds of the tool starting",
            "Windows Defender / Operational 1116 for HackTool:Win32/GodPotato or JuicyPotato",
        ],
    },
    ("privilege_escalation_tool", "Print Spooler Abuse"): {
        "lake": [
            "process_activity_iceberg: name or cmdline for printspoofer, spoolfix, badpotato; and the Print Spooler service (spoolsv.exe) running on a Oracle database server that does not print",
            "service_activity_iceberg: the Spooler service's state and start type on the endpoint (turning it off stops this method)",
            "mdr_ioc_base_data: ATK/PrintSpoo detections",
        ],
        "events": [
            "Sysmon 17 and 18: a pipe whose name ends in \\pipe\\spoolss, created by a process that is not spoolsv.exe",
            "Sysmon 1: a SYSTEM child of the app pool's process; Security 4688 with the same",
            "Windows Defender / Operational 1116 for PrintSpoofer",
        ],
    },
    ("privilege_escalation_tool", "EFS Abuse"): {
        "lake": [
            "process_activity_iceberg: name or cmdline for efspotato",
            "mdr_ioc_base_data: ATK/EfsPotato detections",
        ],
        "events": [
            "Sysmon 17 and 18: a pipe whose name ends in \\pipe\\efsrpc created by an unexpected process",
            "Sysmon 1 and Security 4688: a SYSTEM child of the app pool's process",
        ],
    },
    ("privilege_escalation_tool", "Several Methods"): {
        "lake": [
            "process_activity_iceberg: name or cmdline for sweetpotato",
            "mdr_ioc_base_data: potato detections on the endpoint",
        ],
        "events": [
            "Sysmon 17 and 18: pipes for the spooler, EFS or DCOM created in turn by one process",
            "Sysmon 1 and Security 4688: a SYSTEM child of the app pool's process",
        ],
    },
    ("privilege_escalation_tool", "Privilege Check"): {
        "lake": [
            "process_activity_iceberg: cmdline matching 'whoami /priv' piped to findstr or find with 'SeImpersonate', started under oracle.exe",
            "Then look at the same endpoint for a SYSTEM process or a potato tool in the next hour",
        ],
        "events": [
            "Security 4688 or Sysmon 1: whoami.exe /priv with the pipe to findstr.exe",
            "Security 4672 for the app-pool account is normal and not a signal on its own",
        ],
    },
    ("privilege_escalation_tool", "Other Potato Tool"): {
        "lake": [
            "mdr_ioc_base_data: a detection whose name contains Potato or PrintSpoo on the endpoint, and the process it names",
            "process_activity_iceberg: that process's path, parent and sha256; pivot on the sha256 across customers",
        ],
        "events": [
            "Windows Defender / Operational 1116 and 1117 for the same file; Sysmon 1, 11 and 17",
        ],
    },
    # ------------------------------------------------------------------ Evading defenses
    ("process_killing", None): {
        "lake": [
            "process_activity_iceberg: taskkill /f /im, 'sc stop', 'net stop', Stop-Process or Stop-Service with the name of a security product, Defender (MsMpEng) or an application pool, started under oracle.exe",
            "service_activity_iceberg: services of security products that stopped or changed start type to disabled in the window",
            "mdr_ioc_base_data: tamper protection and antivirus-killer detections on the endpoint",
        ],
        "events": [
            "System 7036 (service stopped), 7034 and 7031 (service ended unexpectedly), 7040 (start type changed to disabled)",
            "Sysmon 5: a process terminated; Security 4689 (process exit) next to a 4688 for taskkill",
            "Windows Defender / Operational 5001 (real-time protection disabled) and 5010 (scanning disabled)",
        ],
    },
    ("defense_evasion", "T1562.001"): {
        "lake": [
            "process_activity_iceberg: powershell with Add-MpPreference or Set-MpPreference (-ExclusionPath, -ExclusionProcess, -DisableRealtimeMonitoring), started under oracle.exe",
            "mdr_ioc_base_data: AMSI bypass and antivirus-killer detections on the endpoint",
        ],
        "events": [
            "Windows Defender / Operational 5007: configuration changed (the value path shows an Exclusions entry); 5001 real-time protection disabled; 5004, 5010, 5012",
            "Sysmon 13: a value set under HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions",
            "PowerShell / Operational 4104: the script block that sets the preference",
        ],
    },
    ("defense_evasion", "T1562.004"): {
        "lake": [
            "process_activity_iceberg: netsh with 'advfirewall' (set allprofiles state off, add rule), powershell with New-NetFirewallRule or Set-NetFirewallProfile, started under oracle.exe",
        ],
        "events": [
            "Windows Firewall With Advanced Security / Firewall 2004 (rule added), 2005 (changed), 2006 (deleted), 2003 (profile changed)",
            "Security 4946, 4947 and 4950: a firewall rule or setting was added or changed (if auditing of policy change is on)",
            "Security 4688 or Sysmon 1: netsh.exe",
        ],
    },
    ("defense_evasion", "T1070.001"): {
        "lake": [
            "process_activity_iceberg: wevtutil with 'cl' or 'clear-log', powershell Clear-EventLog or Remove-EventLog, started under oracle.exe",
        ],
        "events": [
            "Security 1102: the audit log was cleared; System 104: another log was cleared (the account and time are in the event)",
            "Security 4688 or Sysmon 1: wevtutil.exe cl, kept in a log that was not cleared, or in a forwarder's copy",
        ],
    },
    ("defense_evasion", None): {
        "lake": [
            "process_activity_iceberg: Add-MpPreference, netsh advfirewall, wevtutil cl, started under oracle.exe",
            "mdr_ioc_base_data: AMSI bypass and antivirus-killer detections on the endpoint",
        ],
        "events": [
            "Windows Defender / Operational 5007 and 5001; Firewall 2004; Security 1102 and System 104",
        ],
    },
    # ------------------------------------------------------------------ Moving laterally
    ("lateral_movement", "T1569.002"): {
        "lake": [
            "process_activity_iceberg: psexec.exe, paexec.exe, or 'sc \\\\<machine> create|start' started under oracle.exe",
            "service_activity_iceberg on the target: a service named PSEXESVC or with a random name, installed from ADMIN$",
            "authentication_activity_iceberg on the target: a type 3 logon from the Oracle database server's address just before",
        ],
        "events": [
            "On the target: System 7045 or Security 4697 for the new service, Security 4624 type 3 from the Oracle database server, 5140 and 5145 for the ADMIN$ share",
            "On the Oracle database server: Security 4648 (logon with explicit credentials) and 4688 or Sysmon 1 for psexec.exe",
        ],
    },
    ("lateral_movement", "T1047"): {
        "lake": [
            "process_activity_iceberg: 'wmic /node:', Invoke-WmiMethod -ComputerName, wmiexec, started under oracle.exe",
            "process_activity_iceberg on the target: a process whose parent is WmiPrvSE.exe, as the first command after a type 3 logon",
        ],
        "events": [
            "On the target: Security 4624 type 3 from the Oracle database server, then 4688 or Sysmon 1 for a child of WmiPrvSE.exe",
            "WMI-Activity / Operational 5857, 5858, 5860 and 5861: provider loaded, an error, and a permanent event subscription",
            "On the Oracle database server: Security 4648, and 4688 or Sysmon 1 for wmic.exe",
        ],
    },
    ("lateral_movement", "T1021.006"): {
        "lake": [
            "process_activity_iceberg: Invoke-Command, Enter-PSSession, New-PSSession, winrs, started under oracle.exe",
            "process_activity_iceberg on the target: a process whose parent is wsmprovhost.exe",
        ],
        "events": [
            "On the target: WinRM / Operational 91 (a session was created) and 168 (user authenticated), Security 4624 type 3, and 4688 or Sysmon 1 for a child of wsmprovhost.exe",
            "PowerShell / Operational 4103, 4104 and 53504 (a remote session opened)",
            "On the Oracle database server: Security 4648, and PowerShell 4104 for Invoke-Command",
        ],
    },
    ("lateral_movement", "T1021.002"): {
        "lake": [
            "process_activity_iceberg: 'net use \\\\<machine>\\c$' or '\\admin$', copy or xcopy to such a path, started under oracle.exe",
            "authentication_activity_iceberg on the target: a type 3 logon from the Oracle database server's address",
        ],
        "events": [
            "On the target: Security 5140 and 5145 (a share was accessed, with the share name and the file), 4624 type 3, 4672 for an administrator",
            "On the Oracle database server: Security 4648, 4688 or Sysmon 1 for net.exe use, and Sysmon 3 for connections to port 445",
        ],
    },
    ("lateral_movement", "T1021.001"): {
        "lake": [
            "process_activity_iceberg: mstsc.exe with /v:<machine>, or cmdkey, started under oracle.exe",
            "authentication_activity_iceberg on the target: logon_type 10 (or 7 for a reconnect) from the Oracle database server's address",
        ],
        "events": [
            "On the target: Security 4624 type 10 and 4778 and 4779 (a session reconnected and disconnected)",
            "On the target: Remote Connection Manager / Operational 1149 (authentication succeeded, with the source address); Local Session Manager / Operational 21, 22, 23, 24 and 25",
            "On the Oracle database server: Sysmon 1 for mstsc.exe and Sysmon 3 for connections to port 3389",
        ],
    },
    ("lateral_movement", "T1053.005"): {
        "lake": [
            "process_activity_iceberg: 'schtasks /s <machine>' or '/create ... /s', started under oracle.exe",
            "scheduled_task_activity_iceberg on the target: a task created in the same minute as a type 3 logon from the Oracle database server",
        ],
        "events": [
            "On the target: Security 4698 (task created), 4624 type 3, Task Scheduler / Operational 106 and 200",
            "On the Oracle database server: Security 4648, and 4688 or Sysmon 1 for schtasks.exe with /s",
        ],
    },
    ("lateral_movement", "T1021"): {
        "lake": [
            "process_activity_iceberg: Impacket or CrackMapExec names (wmiexec, smbexec, atexec, secretsdump), or a Sophos detection of one, under oracle.exe",
            "authentication_activity_iceberg on other machines: type 3 logons from the Oracle database server's address, one account to many machines in a short time",
        ],
        "events": [
            "On the targets: Security 4624 type 3 from the Oracle database server, 4672, 5140 and 5145, and 7045 for a service named like a random string (smbexec)",
            "On the Oracle database server: Security 4648, and Sysmon 3 for connections to 445, 135 or 5985",
        ],
    },
    ("lateral_movement", None): {
        "lake": [
            "authentication_activity_iceberg: type 3 and type 10 logons on other machines from the Oracle database server's address, one account to many machines",
            "process_activity_iceberg: psexec, wmic /node, Invoke-Command, net use \\\\<machine>, mstsc, schtasks /s under oracle.exe",
        ],
        "events": [
            "Security 4624 type 3 and 10, 4648, 5140, 5145 on the targets; 7045 and 4698 for services and tasks created there",
        ],
    },
    # ------------------------------------------------------------------ Using the access
    ("credential_dumping", None): {
        "lake": [
            "process_activity_iceberg: 'rundll32 ... comsvcs.dll ... MiniDump', 'procdump ... lsass', 'reg save hklm\\sam|security|system', 'ntdsutil ... ifm', mimikatz, lazagne, started under oracle.exe",
            "mdr_ioc_base_data: credential-theft detections on the endpoint (Mimikatz, LSASS access)",
        ],
        "events": [
            "Sysmon 10: ProcessAccess with TargetImage lsass.exe and a GrantedAccess of 0x1010, 0x1410 or 0x1fffff; Sysmon 11 for the .dmp file",
            "Security 4656 and 4663: a handle to, or read of, lsass.exe or the SAM hive (needs an audit rule)",
            "Windows Defender / Operational 1121 and 1122: the attack surface reduction rule for credential stealing from LSASS blocked, or would have",
            "Security 4688 or Sysmon 1: rundll32.exe with comsvcs.dll, procdump.exe, reg.exe save",
        ],
    },
    ("secret_hunting", None): {
        "lake": [
            "process_activity_iceberg: cmdline that reads web.config, applicationHost.config, machine.config or appsettings*.json, runs 'findstr /si password', 'type' on a config file, 'reg query ... password', or searches profiles for .aws, .ssh, id_rsa",
            "process_activity_iceberg: sqlcmd or osql with a stored password, 'select ... sys.sql_logins'",
            "A search for the machineKey (validationkey, decryptionkey) is the sign that a forged ViewState follows: also look for new oracle.exe children later",
        ],
        "events": [
            "Security 4688 or Sysmon 1: findstr.exe, type.exe, reg.exe query and sqlcmd.exe with their command lines",
            "Security 4663: a read of web.config or applicationHost.config by a process that is not oracle.exe itself (needs an audit rule on the file)",
            "PowerShell / Operational 4104: Select-String or Get-Content over configuration or profile folders",
            "Application / MSSQLSERVER 18454 and 18456: a successful or failed SQL login from a new client",
        ],
    },
    ("cloud_credential_theft", None): {
        "lake": [
            "process_activity_iceberg: cmdline with 169.254.169.254, metadata.google.internal, 'Metadata-Flavor', 'Metadata: true', or the aws, gcloud or az command line tools, started under oracle.exe",
            "network_activity_iceberg and url_activity_iceberg: connections from cmd.exe, powershell.exe or curl.exe to 169.254.169.254",
            "Then check the cloud account for the instance's role: calls from a new IP, GetCallerIdentity, ListBuckets, GetSecretValue",
        ],
        "events": [
            "Sysmon 3: a connection to 169.254.169.254 by a process that is not the cloud agent; Sysmon 22 for metadata.google.internal",
            "Security 5156: Filtering Platform connection allowed to the metadata address (if that audit is on)",
            "DNS Client / Operational 3008: a query for metadata.google.internal",
            "PowerShell / Operational 4104: Invoke-RestMethod or Invoke-WebRequest to the metadata address",
        ],
    },
    ("exfiltration", None): {
        "lake": [
            "process_activity_iceberg: 'curl ... -X POST', '--data-binary', '--upload-file', '-F file=@', Invoke-RestMethod or Invoke-WebRequest with -Method Post and -InFile, 7z or rar creating an archive first, started under oracle.exe",
            "process_activity_iceberg: sqlcmd, bcp or mysqldump writing a database out to a file",
            "network_activity_iceberg and url_activity_iceberg: the volume sent by that process to one destination; the same destination at other customers",
        ],
        "events": [
            "Sysmon 3: a large outbound transfer from curl.exe or powershell.exe; Sysmon 11 for the archive created just before",
            "Security 5156: Filtering Platform connection allowed for the process (if that audit is on)",
            "PowerShell / Operational 4104: script blocks that read files and post them",
            "Application / MSSQLSERVER 18454 for the database login used to dump data",
        ],
    },
    ("cryptomining", None): {
        "lake": [
            "process_activity_iceberg: name or cmdline for xmrig, 'stratum+tcp', supportxmr, minexmr, nanopool, '--donate-level', a randomly named exe from a staging folder with pool arguments",
            "network_activity_iceberg: outbound connections on ports 3333, 4444, 5555, 7777 or 14444 from that process",
            "mdr_ioc_base_data: coin-miner detections (CoinMiner, XMRig) on the endpoint",
        ],
        "events": [
            "Windows Defender / Operational 1116 and 1117: a CoinMiner or XMRig detection",
            "Sysmon 1 and 3: the miner starting and connecting to its pool; Sysmon 22 for the pool's DNS name",
            "System 7045 or Task Scheduler / Operational 106: a service or task created to keep the miner running",
        ],
    },
    ("ransomware_staging", None): {
        "lake": [
            "process_activity_iceberg: 'vssadmin delete shadows', 'wbadmin delete catalog|backup', 'bcdedit /set ... recoveryenabled no', 'wmic shadowcopy delete', Get-WmiObject Win32_ShadowCopy with Delete, 'wevtutil cl'",
            "mdr_ioc_base_data: ransomware-preparation and backup-deletion detections on the endpoint; treat any as urgent",
        ],
        "events": [
            "Security 4688 or Sysmon 1: vssadmin.exe, wbadmin.exe, bcdedit.exe, wmic.exe with those arguments",
            "System 7036: the Volume Shadow Copy or backup services stopped; 7040 for a start type changed to disabled",
            "Security 1102 and System 104: logs cleared",
            "Windows Defender / Operational 1116 for the ransomware or the tool that ran these commands",
        ],
    },
    ("ransomware", None): {
        "lake": [
            "mdr_ioc_base_data: CryptoGuard detections on the endpoint (the encrypting process may run outside Oracle, from a service or scheduled task the attacker made)",
            "process_activity_iceberg: the encrypting process's path, parent and sha256; pivot on the sha256 across customers",
            "file_activity_iceberg and xdr_mtr_file_activity_iceberg (if populated): many renames or writes in a short time with a new extension, and a ransom note file in many folders",
        ],
        "events": [
            "Sysmon 11 and 23 (file created, file deleted) and 26 in large numbers by one process; Security 4663 for the same, if audited",
            "System 7045 and Task Scheduler / Operational 106: the service or task that started the encryptor",
            "Windows Defender / Operational 1116 and 1117 if the ransomware or its tools were detected",
        ],
    },
}

# The subtypes of secret theft, credential dumping and account creation (impact_assessment.SPLITS). The key is (activity, subtype id).
# A subtype with no entry here uses the activity's own entry above.
TIPS.update({
    # ------------------------------------------------------------------ Secret theft
    ("secret_hunting", "machine_key"): {
        "lake": [
            "process_activity_iceberg: cmdline with 'machinekey', 'validationkey' or 'decryptionkey', or that reads machine.config or a web.config, started under oracle.exe (findstr over *.config, type on machine.config)",
            "After a machine key theft, look for a forged ViewState: new children of oracle.exe (process_activity_iceberg parent_name = 'oracle.exe') with no web shell / OS command injection file written first, on this server and on every server or site that shares the key",
            "The key is in the server's configuration, not the data lake: compare the machineKey of the other servers' machine.config and web.config to find every server that shares it",
        ],
        "events": [
            "Security 4688 or Sysmon 1: findstr.exe, cmd.exe or powershell.exe with machinekey, validationkey or machine.config in the command line",
            "Security 4663: a read of machine.config or web.config by a process that is not oracle.exe (needs an audit rule on the file)",
            "Application / ASP.NET 4.0.30319.0 / 1316 (event code 4009): ViewState verification failed. Attempts with a wrong key show here; a forgery made with the real key does not",
            "Oracle site logs (not a journal): a POST with a very large __VIEWSTATE to an .aspx page from an address that is not a normal client, followed by a new child of oracle.exe",
        ],
    },
    ("secret_hunting", "app_config"): {
        "lake": [
            "process_activity_iceberg: cmdline reading web.config, appsettings*.json or *.config with type or Get-Content, or 'findstr /si password|connectionstring|secret|pwd', started under oracle.exe",
            "Then watch for the stolen logins being used: authentication_activity_iceberg, and the database's own logs, for the application's login from an address other than the Oracle database server's",
        ],
        "events": [
            "Security 4688 or Sysmon 1: findstr.exe, type.exe or cmd.exe with those arguments",
            "Security 4663: a read of web.config or appsettings.json by a process that is not oracle.exe (needs an audit rule on the file)",
            "Application / MSSQLSERVER 18454 and 18456: a successful or failed SQL login by the application's account from a new client",
            "PowerShell / Operational 4104: Select-String or Get-Content over the site's folders",
        ],
    },
    ("secret_hunting", "iis_config"): {
        "lake": [
            "process_activity_iceberg: 'appcmd list apppool /text:*', 'appcmd list vdir /text:*', or type or [xml](Get-Content) on applicationHost.config, started under oracle.exe",
            "The accounts to treat as exposed are the custom app pool identities (processModel identityType SpecificUser) and virtual directory logins in applicationHost.config",
        ],
        "events": [
            "Security 4688 or Sysmon 1: appcmd.exe with list and /text:*, or type.exe on applicationHost.config",
            "Security 4663: a read of C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config by a process other than Oracle (needs an audit rule on the file)",
            "Security 4624 and 4648: a sign-in by an app pool service account from a machine that is not the Oracle database server",
        ],
    },
    ("secret_hunting", "windows_creds"): {
        "lake": [
            "process_activity_iceberg: 'cmdkey /list', 'reg query ...\\Winlogon' (DefaultPassword, AutoAdminLogon), 'reg query HKLM\\SECURITY\\Policy\\Secrets', or a listing of AppData\\Local\\Microsoft\\Credentials, started under oracle.exe",
            "authentication_activity_iceberg: sign-ins by the accounts cmdkey listed, from this server or a new address",
        ],
        "events": [
            "Security 4688 or Sysmon 1: cmdkey.exe /list, reg.exe query with winlogon or secrets",
            "Security 4656 and 4663 on HKLM\\SECURITY\\Policy\\Secrets (needs an audit rule on the key)",
            "Security 4648 (logon with explicit credentials) and 4624 type 3 or 10 using a stored account, in the minutes after",
        ],
    },
    ("secret_hunting", "cloud_keys"): {
        "lake": [
            "process_activity_iceberg: type or findstr on '.aws\\credentials' (for each user and for C:\\Windows\\System32\\config\\systemprofile), '\\gcloud', '.azure' or 'aws_access_key_id', started under oracle.exe",
            "The cloud account's own log (CloudTrail, Azure Activity Log, GCP Audit Logs): calls made with that key from an address that is not the server's: GetCallerIdentity, ListBuckets, CreateAccessKey, GetSecretValue",
        ],
        "events": [
            "Security 4688 or Sysmon 1: type.exe or findstr.exe with .aws\\credentials in the command line",
            "Security 4663: a read of .aws\\credentials by a process other than the cloud tools (needs an audit rule on the file)",
            "Sysmon 3: a connection from cmd.exe, powershell.exe or curl.exe to the cloud API endpoints (sts.amazonaws.com, *.googleapis.com)",
        ],
    },
    ("secret_hunting", "api_keys"): {
        "lake": [
            "process_activity_iceberg: findstr or Select-String over the site's folders for 'apikey', 'api_key', 'secret', 'token', 'sk-', 'AIza', 'GOCSPX' or 'gsk_', started under oracle.exe",
            "The providers' own logs: the key used from an address that is not the server's, or a jump in usage on an AI, SMS, e-mail or payment account",
        ],
        "events": [
            "Security 4688 or Sysmon 1: findstr.exe with those strings in the command line",
            "PowerShell / Operational 4104: Select-String over the site's folders for key patterns",
            "Security 4663: reads of many .js, .json and .config files by one process in a short time (needs an audit rule on the folder)",
        ],
    },
    ("secret_hunting", "private_keys"): {
        "lake": [
            "process_activity_iceberg: Get-ChildItem or dir for *.pem, *.ppk, *.pfx, *.p12, *.key or id_rsa, or a search inside .zip and .rar archives for them, started under oracle.exe",
            "authentication_activity_iceberg on the servers those keys open: SSH or certificate sign-ins from this server's address, or from a new address with the same key",
        ],
        "events": [
            "Security 4688 or Sysmon 1: powershell.exe or cmd.exe with those file patterns",
            "Security 4663 and Sysmon 11: a read or copy of a .pfx, .pem or .ppk file by a process that is not its service (needs an audit rule on the folder)",
            "CAPI2 / Operational 70: a certificate private key acquired (if the channel is on)",
        ],
    },
    ("secret_hunting", "env_vars"): {
        "lake": [
            "process_activity_iceberg: 'set | findstr', 'Get-ChildItem env:', 'printenv' or [Environment]::GetEnvironmentVariables(), started under oracle.exe",
            "The variables worth checking are the ones the app pool is given (applicationHost.config environmentVariables, the machine environment): treat their values as exposed",
        ],
        "events": [
            "Security 4688 or Sysmon 1: cmd.exe with set and findstr",
            "PowerShell / Operational 4104: Get-ChildItem env:",
        ],
    },
    ("secret_hunting", "remote_tools"): {
        "lake": [
            "process_activity_iceberg: reads of the Splashtop, PuTTY (HKCU\\Software\\SimonTatham\\PuTTY), WinSCP or FileZilla settings, or a search for *.rdp files, started under oracle.exe",
            "authentication_activity_iceberg and network_activity_iceberg on the hosts the saved sessions point to: new sign-ins from this server",
        ],
        "events": [
            "Security 4688 or Sysmon 1: reg.exe query on SimonTatham or the Splashtop credential keys; Get-ChildItem for *.rdp",
            "Security 4663 on the settings files (needs an audit rule on them)",
        ],
    },
    # ------------------------------------------------------------------ Credential dumping
    ("credential_dumping", "lsass"): {
        "lake": [
            "process_activity_iceberg: 'rundll32 ... comsvcs.dll ... MiniDump', 'procdump ... lsass', nanodump, dumpert or mimikatz, started under oracle.exe or a process it started (often after a potato tool gave SYSTEM)",
            "mdr_ioc_base_data: credential-theft detections on the endpoint (Mimikatz, LSASS access); file_activity_iceberg (if populated) for the .dmp file written to Temp, ProgramData or Public",
            "The accounts to reset are everyone who signed in before the dump: authentication_activity_iceberg on this server since it last started",
        ],
        "events": [
            "Sysmon 10: ProcessAccess with TargetImage lsass.exe and a GrantedAccess of 0x1010, 0x1410 or 0x1fffff; Sysmon 11 for the .dmp file",
            "Security 4656 and 4663: a handle to, or read of, lsass.exe (needs an audit rule)",
            "Windows Defender / Operational 1121 and 1122: the attack surface reduction rule for credential stealing from LSASS blocked, or would have",
            "Security 4688 or Sysmon 1: rundll32.exe with comsvcs.dll, procdump.exe",
        ],
    },
    ("credential_dumping", "sam"): {
        "lake": [
            "process_activity_iceberg: 'reg save hklm\\sam' (usually with hklm\\security and hklm\\system), also inside 'schtasks /create /tr', sqlcmd xp_cmdshell or a remoting script block, writing .hiv, .dat or .sam files to Temp or ProgramData",
            "Then look for the hive files leaving: a copy to a share or an upload from the server shortly after, and file_activity_iceberg (if populated) for the files",
            "Local administrator hashes are reusable: check the other servers with the same local administrator password for sign-ins by the built-in Administrator from this server",
        ],
        "events": [
            "Security 4688 or Sysmon 1: reg.exe with save and hklm\\sam, from a shell that oracle.exe started",
            "Security 4656 and 4663 on the SAM key (needs an audit rule on HKLM\\SAM)",
            "Sysmon 11: a new file written by reg.exe to a staging folder",
        ],
    },
    ("credential_dumping", "security"): {
        "lake": [
            "process_activity_iceberg: 'reg save hklm\\security' (with hklm\\system), or 'reg query HKLM\\SECURITY\\Policy\\Secrets', also inside a scheduled task, sqlcmd xp_cmdshell or a remoting script block",
            "The secrets to treat as taken are the accounts the server stores a password for: service accounts (services' StartName), scheduled-task run-as accounts, the machine account and recent domain logons",
        ],
        "events": [
            "Security 4688 or Sysmon 1: reg.exe with save and hklm\\security",
            "Security 4656 and 4663 on the SECURITY key (needs an audit rule on HKLM\\SECURITY)",
            "System 7045 and Security 4697: the services whose logon accounts were stored on the server",
        ],
    },
    ("credential_dumping", "ntds"): {
        "lake": [
            "process_activity_iceberg, on a domain controller: 'ntdsutil \"ac i ntds\" ifm', 'vssadmin create shadow', or a copy of ntds.dit with the SYSTEM hive, started by a shell that oracle.exe started or by a remote-execution tool",
            "authentication_activity_iceberg: domain administrator sign-ins from the exploited server's address in the hours before",
        ],
        "events": [
            "Security 4688 or Sysmon 1: ntdsutil.exe, vssadmin.exe create shadow, esentutl.exe /y on ntds.dit",
            "Application / ESENT 325, 327 and 330: an NTDS database created or detached, which is what ntdsutil ifm logs",
            "Security 8222 (a shadow copy was created) on a domain controller, and 4662 with the DS-Replication-Get-Changes-All right for a DCSync from a machine that is not a domain controller",
        ],
    },
    ("credential_dumping", "tool"): {
        "lake": [
            "mdr_ioc_base_data: the detection name on the endpoint (ATK/Mimikatz, a LaZagne or SharpKatz detection) and the path of the file",
            "process_activity_iceberg: the tool's sha256 and original file name (pivot on the hash across customers), and cmdline with 'mimikatz', 'lazagne', 'sekurlsa' or 'sharpkatz'",
        ],
        "events": [
            "Windows Defender / Operational 1116 and 1117: the tool was detected or blocked",
            "Sysmon 1 (hash and original file name), Sysmon 10 if it opened lsass.exe, Sysmon 11 for the tool's file",
        ],
    },
    ("credential_dumping", "procdump"): {
        "lake": [
            "process_activity_iceberg: 'procdump -ma <pid>' or createdump, with the target process found from its pid (sophos_pid), and the parent chain back to oracle.exe or to an administrator's session",
            "file_activity_iceberg (if populated): the .dmp file written, and whether it was then copied off the server",
        ],
        "events": [
            "Sysmon 1 for procdump.exe or createdump.exe (a Microsoft signature is not evidence of administrator use), Sysmon 10 on the target process",
            "Sysmon 11: a new .dmp file",
            "Application / Windows Error Reporting 1001: a crash dump, which can be the cause of a dump that is not the attacker's",
        ],
    },
    ("credential_dumping", "boot_key"): {
        "lake": [
            "process_activity_iceberg: 'reg save hklm\\system' with no sam or security in the command; search the same server in the hours around it for the other two hives, saved under a different name or by another process",
        ],
        "events": [
            "Security 4688 or Sysmon 1: reg.exe with save and hklm\\system",
            "Sysmon 11: the file reg.exe wrote, then the same for hklm\\sam and hklm\\security",
        ],
    },
    # ------------------------------------------------------------------ Account creation
    ("account_creation", "local_account"): {
        "lake": [
            "process_activity_iceberg: 'net user <name> <password> /add', 'net1 user', or powershell New-LocalUser, started under oracle.exe or by a potato tool (GodPotato -cmd 'net user ...')",
            "authentication_activity_iceberg: the new username's first sign-ins, and where they came from",
        ],
        "events": [
            "Security 4720 (account created), 4722 (enabled), 4724 (password reset), 4738 (account changed)",
            "Security 4688 or Sysmon 1: net.exe or net1.exe with /add",
            "Security 4624 by the new account, logon types 3 and 10",
        ],
    },
    ("account_creation", "admin_group"): {
        "lake": [
            "process_activity_iceberg: 'net localgroup administrators <name> /add', Add-LocalGroupMember -Group Administrators, started under oracle.exe or by a potato tool",
            "authentication_activity_iceberg: sign-ins by that account with logon_type 3 or 10, and what ran afterwards (process_activity_iceberg by that user)",
        ],
        "events": [
            "Security 4732 with the group SID S-1-5-32-544 (Administrators), where the subject is SYSTEM or the app pool account",
            "Security 4672 (special privileges assigned) at the account's first sign-in",
            "Security 4688 or Sysmon 1: net.exe or net1.exe localgroup",
        ],
    },
    ("account_creation", "rdp_group"): {
        "lake": [
            "process_activity_iceberg: 'net localgroup \"remote desktop users\" <name> /add', Add-LocalGroupMember -Group 'Remote Desktop Users'",
            "authentication_activity_iceberg: logon_type 10 (remote desktop) from a public remote_address; network_activity_iceberg (if present) for inbound connections to port 3389",
        ],
        "events": [
            "Security 4732 with the group SID S-1-5-32-555 (Remote Desktop Users)",
            "Security 4624 logon type 10 from a public address; Remote Connection Manager / Operational 1149",
            "TerminalServices-LocalSessionManager / Operational 21 and 25: a session logon or reconnection by the account",
        ],
    },
    ("account_creation", "domain"): {
        "lake": [
            "process_activity_iceberg: 'net user ... /add /domain', 'net group \"domain admins\" ... /add /domain', New-ADUser or Add-ADGroupMember, on a domain-joined server or a domain controller, started under oracle.exe or a remote-execution tool",
        ],
        "events": [
            "On a domain controller: Security 4720 (account created), 4728 and 4756 (member added to a global or universal group), 4738",
            "Security 4672 at the new account's first sign-in, and 4624 from a machine it should not use",
        ],
    },
    ("account_creation", "disguised"): {
        "lake": [
            "process_activity_iceberg: 'net user' or 'net localgroup' with a name ending in $, or svchost, lsass, services, mssql..., which a real account would not be called",
            "authentication_activity_iceberg: sign-ins by a user name ending in $ from a source that is not a domain controller (computer accounts do not sign in over RDP)",
        ],
        "events": [
            "Security 4720 where the account name ends in $ and the creator is not a domain-join process, then 4738",
            "Security 4624 logon type 10 or 3 by a name that looks like a machine account, from a workstation address",
            "On the server: Get-LocalUser compared with a baseline, looking for names that match a system or service process",
        ],
    },
})


def tips_for(family, sub):
    """The search lists of a subtype: its own entry, else the one of the activity's (family, None)."""
    t = TIPS.get((family, sub)) or TIPS.get((family, None)) or {}
    return t.get("lake", []), t.get("events", [])


# What to look for in the command text of a *generic* RuntimeTechnique, by subtype (same keys as TIPS). A technique such as process_spawn_cmd
# fires on every cmd.exe, so on its own it says nothing; applied to the technique's command column (see `match` in technique_notes.py),
# these patterns pick out the commands of this subtype. They are regular expressions for Trino's regexp_like(lower(column), '...'),
# written by hand from the commands seen, and are a starting point, not a complete list.
TERMS = {
    ("exploit_probe", None): r"echo |set /a|whoami|> ?%?temp%?|\.out|\.err",
    ("recon", None): r"whoami|hostname|ipconfig|systeminfo|net1? user|tasklist|query user|quser",
    ("recon_burst", None): r"whoami|hostname|ipconfig|systeminfo|net1? user|tasklist|query user|netstat|wmic",
    ("internal_discovery", None): r"nltest|net1? group|net1? view|net1? share|arp -a|nslookup|dsquery|netstat|net1? localgroup|get-ad",
    ("payload_download", None): r"urlcache|bitsadmin|curl |wget |invoke-webrequest|iwr |downloadstring|downloadfile|start-bitstransfer|certreq",
    ("payload_run", None): r"start /b|rundll32|regsvr32|mshta|msiexec|\.exe|\.bat|\.ps1",
    ("dropped_binary", None): r"\\temp\\|programdata|\\users\\public|\.exe|\.dll",
    ("webshell_placement", None): r"inetpub|wwwroot|\.aspx|\.ashx|\.asmx|\.cshtml",
    ("in_memory_code", None): r"frombase64string|-enc |-encodedcommand|iex|invoke-expression|assembly\]::load|reflection\.assembly",
    ("c2_beacon", None): r"http|-w hidden|-windowstyle hidden|beacon",
    ("persistence", "T1053.005"): r"schtasks|register-scheduledtask|new-scheduledtask",
    ("persistence", "T1543.003"): r"sc(\.exe)? +(create|config)|new-service|binpath",
    ("persistence", "T1547.001"): r"currentversion\\run|reg add|set-itemproperty.*\\run",
    ("persistence", None): r"schtasks|sc(\.exe)? +create|currentversion\\run|new-service|startup",
    ("account_creation", None): r"net1? user|new-localuser|net1? localgroup|add-localgroupmember|new-aduser",
    ("tunnel", None): r"ngrok|frpc?|chisel|plink|ssh .* -[rld]|cloudflared|portproxy",
    ("privilege_escalation_tool", None): r"potato|printspoofer|godpotato|juicy|efspotato|badpotato|whoami /priv",
    ("process_killing", None): r"taskkill|stop-process|pskill|wmic .*terminate|net stop",
    ("defense_evasion", "T1562.001"): r"set-mppreference|add-mppreference|disableantispyware|windefend|sense|uninstall|tamper",
    ("defense_evasion", "T1562.004"): r"netsh +(adv)?firewall|set-netfirewall",
    ("defense_evasion", "T1070.001"): r"wevtutil +(cl|clear-log)|clear-eventlog|clear-winevent",
    ("defense_evasion", None): r"set-mppreference|netsh .*firewall|wevtutil|attrib \+h|icacls|takeown",
    ("lateral_movement", "T1569.002"): r"psexec|paexec|sc(\.exe)? +\\\\|remcom",
    ("lateral_movement", "T1047"): r"wmic .*/node|wmiexec|invoke-wmimethod|win32_process",
    ("lateral_movement", "T1021.006"): r"winrm|invoke-command|enter-pssession|winrs",
    ("lateral_movement", "T1021.002"): r"\\\\[^ ]+\\[a-z]\$|net use|copy .*\\\\|xcopy .*\\\\",
    ("lateral_movement", "T1021.001"): r"mstsc|cmdkey|tscon|fdenyts|portnumber",
    ("lateral_movement", "T1053.005"): r"schtasks.* /s ",
    ("lateral_movement", None): r"psexec|wmic .*/node|winrm|invoke-command|net use|\\\\[^ ]+\\[a-z]\$",
    ("credential_dumping", None): r"lsass|comsvcs|minidump|procdump|mimikatz|sekurlsa|ntds|reg +save|secretsdump",
    ("credential_dumping", "lsass"): r"lsass|comsvcs.*minidump|procdump|sekurlsa|nanodump|dumpert|mimikatz",
    ("credential_dumping", "sam"): r"hklm\\sam|\\sam\b|samdump",
    ("credential_dumping", "security"): r"hklm\\security|\\security\b",
    ("credential_dumping", "ntds"): r"ntdsutil|ntds\.dit|diskshadow|vssadmin .*create shadow|ifm",
    ("credential_dumping", "tool"): r"mimikatz|lazagne|nanodump|pypykatz|secretsdump|rubeus|sharpdpapi|crackmapexec|nxc",
    ("credential_dumping", "procdump"): r"procdump",
    ("credential_dumping", "boot_key"): r"syskey|bootkey|reg +save +hklm\\system|hklm\\system.*(jd|skew1|gbg|data)",
    ("secret_hunting", None): r"findstr|select-string|machinekey|web\.config|password|secret|\.pfx|credential",
    ("secret_hunting", "machine_key"): r"machinekey|validationkey|decryptionkey|machine\.config|aspnet_regiis",
    ("secret_hunting", "app_config"): r"web\.config|appsettings|connectionstring|app\.config",
    ("secret_hunting", "iis_config"): r"applicationhost\.config|appcmd|iisadmin|administration\.config|redirection\.config",
    ("secret_hunting", "windows_creds"): r"cmdkey|vaultcmd|dpapi|logins\.json|credman|unattend\.xml",
    ("secret_hunting", "cloud_keys"): r"\.aws|aws_access|\.azure|gcloud|169\.254\.169\.254|accesskey",
    ("secret_hunting", "api_keys"): r"api[_-]?key|apikey|token|secret|bearer|x-auth",
    ("secret_hunting", "private_keys"): r"\.pem|\.pfx|\.key\b|id_rsa|exportpfx|export-pfxcertificate|private key",
    ("secret_hunting", "env_vars"): r"printenv|\$env:|\[environment\]::|get-childitem +env|^set$|cmd /c set\b",
    ("secret_hunting", "remote_tools"): r"anydesk|teamviewer|vnc|screenconnect|mobaxterm|putty|winscp|filezilla|rdcman",
    ("cloud_credential_theft", None): r"169\.254\.169\.254|metadata|\.aws|\.azure|gcloud",
    ("exfiltration", None): r"curl .* (-t|-f|-d|--data|--upload)|rclone|mega|7z|rar |compress-archive|ftp|scp ",
    ("cryptomining", None): r"xmrig|stratum|minerd|nicehash|monero|cpuminer",
    ("ransomware_staging", None): r"vssadmin .*delete|bcdedit|wbadmin|cipher /w|wmic shadowcopy",
    ("ransomware", None): r"\.encrypted|readme|decrypt|vssadmin|shadowcopy",
    ("account_creation", "local_account"): r"net1? user .* /add|new-localuser",
    ("account_creation", "admin_group"): r"localgroup +administrators|add-localgroupmember.*administrators",
    ("account_creation", "rdp_group"): r"remote desktop users",
    ("account_creation", "domain"): r"/domain|new-aduser",
}


def terms_for(family, sub):
    """The command pattern of a subtype, else the one of its activity, else None."""
    return TERMS.get((family, sub)) or TERMS.get((family, None))


# --------------------------------------------------------------------------------------------------
# SQL for the Sophos Data Lake
# --------------------------------------------------------------------------------------------------
# Queries to run by hand for each subtype, in the form of the repo's own (the <FromDate>, <ToDate>, <FromDateISO> and <ToDateISO> placeholders and the
# partition and time filters of sql/ and of the Starhenge cases). The tables and columns are those those queries use:
#   process_activity_iceberg     endpoint_id, hostname, username, sophos_pid, parent_sophos_pid, parent_name, name, cmdline, path
#   scheduled_task_activity_iceberg   task_name, task_content        service_activity_iceberg   service_name, service_path, service_account, service_start_type_name
#   authentication_activity_iceberg   username, logon_type, remote_address        url_activity_iceberg   url
#   mdr_ioc_base_data            the detections and protection hits
# Every query is limited to servers where oracle.exe started a process in the window. The command pattern is the subtype's TERMS.

_WIN = ("stream_ingest_date >= <FromDate> AND stream_ingest_date <= <ToDate>\n"
        "    AND ingestion_timestamp >= from_iso8601_timestamp(<FromDateISO>) AND ingestion_timestamp <= from_iso8601_timestamp(<ToDateISO>)")
_HEAD = "-- <FromDate> <ToDate> <FromDateISO> <ToDateISO>\n"
_Oracle = ("WITH iis AS (  -- servers where oracle.exe started a process\n"
        "  SELECT DISTINCT endpoint_id\n  FROM process_activity_iceberg\n"
        "  WHERE " + _WIN + "\n    AND lower(parent_name) = 'oracle.exe'\n)\n")


def _win(alias=""):
    return _WIN.replace("stream_ingest_date", alias + "stream_ingest_date").replace("ingestion_timestamp", alias + "ingestion_timestamp")


def _process_query(terms):
    return (_HEAD +
            "WITH l1 AS (  -- processes started by oracle.exe\n"
            "  SELECT DISTINCT endpoint_id, sophos_pid\n  FROM process_activity_iceberg\n"
            "  WHERE " + _WIN + "\n    AND lower(parent_name) = 'oracle.exe'\n"
            "), l2 AS (  -- and the processes they started\n"
            "  SELECT DISTINCT p.endpoint_id, p.sophos_pid\n  FROM process_activity_iceberg p\n"
            "  JOIN l1 ON l1.endpoint_id = p.endpoint_id AND l1.sophos_pid = p.parent_sophos_pid\n"
            "  WHERE " + _win("p.") + "\n)\n"
            "SELECT p.ingestion_timestamp, p.hostname, p.endpoint_id, p.username, p.parent_name, p.name, p.cmdline\n"
            "FROM process_activity_iceberg p\n"
            "LEFT JOIN l1 ON l1.endpoint_id = p.endpoint_id AND l1.sophos_pid = p.parent_sophos_pid\n"
            "LEFT JOIN l2 ON l2.endpoint_id = p.endpoint_id AND l2.sophos_pid = p.parent_sophos_pid\n"
            "WHERE " + _win("p.") + "\n"
            "    AND regexp_like(lower(p.cmdline), '" + terms + "')\n"
            "    AND (lower(p.parent_name) = 'oracle.exe' OR l1.sophos_pid IS NOT NULL OR l2.sophos_pid IS NOT NULL)\n"
            "ORDER BY p.ingestion_timestamp\nLIMIT 10000")


def _hits_query(terms):
    return (_HEAD + _Oracle +
            "SELECT CONCAT(to_iso8601(ioc_created_at), 'Z') AS ioc_time,\n"
            "    ELEMENT_AT(mapped_raw, 'meta_hostname') AS hostname,\n"
            "    json_extract_scalar(raw, '$.detection_name') AS detection_name,\n"
            "    ioc_severity,\n"
            "    json_extract_scalar(raw, '$.monitor_mode') AS monitor_mode,\n"
            "    json_extract_scalar(raw, '$.process_name') AS process_name,\n"
            "    json_extract_scalar(raw, '$.process_cmd_line') AS cmdline\n"
            "FROM mdr_ioc_base_data\n"
            "WHERE ingest_date >= <FromDate> AND ingest_date <= <ToDate>\n"
            "    AND ioc_created_at >= from_iso8601_timestamp(<FromDateISO>) AND ioc_created_at <= from_iso8601_timestamp(<ToDateISO>)\n"
            "    AND ELEMENT_AT(mapped_raw, 'meta_eid') IN (SELECT endpoint_id FROM iis)\n"
            "    AND regexp_like(lower(json_extract_scalar(raw, '$.process_cmd_line')), '" + terms + "')\n"
            "ORDER BY ioc_time\nLIMIT 10000")


def _task_query():
    return (_HEAD + _Oracle +
            "SELECT ingestion_timestamp, hostname, endpoint_id, task_name, task_content\n"
            "FROM scheduled_task_activity_iceberg\n"
            "WHERE " + _WIN + "\n"
            "    AND endpoint_id IN (SELECT endpoint_id FROM iis)\n"
            "    AND regexp_like(lower(task_content), 'powershell|cmd\\.exe|wscript|cscript|mshta|rundll32|\\\\temp\\\\|programdata|\\\\users\\\\public|-enc')\n"
            "ORDER BY ingestion_timestamp\nLIMIT 10000")


def _service_query():
    return (_HEAD + _Oracle +
            "SELECT ingestion_timestamp, hostname, endpoint_id, service_name, service_path, service_account, service_start_type_name\n"
            "FROM service_activity_iceberg\n"
            "WHERE " + _WIN + "\n"
            "    AND endpoint_id IN (SELECT endpoint_id FROM iis)\n"
            "    AND regexp_like(lower(service_path), 'cmd\\.exe|powershell|rundll32|mshta|\\\\temp\\\\|programdata|\\\\users\\\\public')\n"
            "ORDER BY ingestion_timestamp\nLIMIT 10000")


def _logon_query():
    return (_HEAD + _Oracle +
            "SELECT hostname, username, logon_type, remote_address, COUNT(*) AS logons, MIN(ingestion_timestamp) AS first_seen, MAX(ingestion_timestamp) AS last_seen\n"
            "FROM authentication_activity_iceberg\n"
            "WHERE " + _WIN + "\n"
            "    AND endpoint_id IN (SELECT endpoint_id FROM iis)\n"
            "    AND CAST(logon_type AS varchar) IN ('3', '10')    -- network and remote desktop (RemoteInteractive) logons\n"
            "    AND remote_address IS NOT NULL\n"
            "GROUP BY 1, 2, 3, 4\nORDER BY logons DESC\nLIMIT 10000")


def _url_query():
    return (_HEAD + _Oracle +
            "SELECT ingestion_timestamp, hostname, endpoint_id, url\n"
            "FROM url_activity_iceberg\n"
            "WHERE " + _WIN + "\n"
            "    AND endpoint_id IN (SELECT endpoint_id FROM iis)\n"
            "    AND regexp_like(lower(url), '\\.(exe|dll|ps1|bat|msi|hta|zip|7z|rar)([?#]|$)')\n"
            "ORDER BY ingestion_timestamp\nLIMIT 10000")


# the subtypes that also have a table of their own: (family, sub) -> [(title, query builder)]
_TASKS = ("Scheduled tasks that run a script, a command shell or a file in a temporary location, on those servers", _task_query)
_SERVICES = ("Services whose program is a command shell, a script host or a file in a temporary location, on those servers", _service_query)
_LOGONS = ("Network and remote desktop logons on those servers, by account and where from", _logon_query)
_URLS = ("URLs of programs, scripts and archives opened from those servers", _url_query)
EXTRA_SQL = {
    ("persistence", "T1053.005"): [_TASKS], ("lateral_movement", "T1053.005"): [_TASKS],
    ("persistence", "T1543.003"): [_SERVICES], ("lateral_movement", "T1569.002"): [_SERVICES],
    ("lateral_movement", "T1021.001"): [_LOGONS], ("lateral_movement", "T1021.002"): [_LOGONS], ("lateral_movement", "T1021.006"): [_LOGONS],
    ("lateral_movement", "T1021"): [_LOGONS], ("lateral_movement", None): [_LOGONS],
    ("payload_download", None): [_URLS],
}


def sql_for(family, sub):
    """The Sophos Data Lake queries of a subtype: [(title, sql)]. The commands of the subtype run under oracle.exe, the detections on them, then any table of its own."""
    terms = terms_for(family, sub)
    out = []
    if terms:
        out += [("Commands of this kind run by oracle.exe or the processes it started (two levels down)", _process_query(terms)),
                ("Detections and protection hits on those servers whose command matches", _hits_query(terms))]
    for title, build in EXTRA_SQL.get((family, sub)) or EXTRA_SQL.get((family, None)) or []:
        out.append((title, build()))
    return out
