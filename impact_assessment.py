"""
Impact assessment of each type of command attackers ran after a NemesOracle exploit (CVE-2026-127507).

One row per subtype, grouped by type, as in the "What attackers did" table of command_report.py, in two tables: what is left to deal with
after the vulnerability is patched (Requiring further action) and what is over with the patch (Transient activities):
  Type | Subtype | Tier | What is it | Downstream capabilities gained | Guidance | Prevalence | Hunting Guide

  Type             the part of an attack, as command_report names them: Probing and Recon, Getting In, Maintaining Access, Escalating
                   Privileges, Evading Defenses, Moving Laterally, Using the Access
  Subtype          the row of that table: an activity (Exploit Probe, Payload Run, ...), or for persistence, lateral movement and defense
                   evasion the kind of it (Scheduled Task, Windows Service, Clear Windows Event Logs, ...), and for privilege escalation
                   the method (DCOM Abuse, Print Spooler Abuse, ...). Commands are sorted into subtypes as command_report does. Secret theft,
                   credential dumping and account creation are split further by what the command shows (SPLITS): the kind of secret (ASP.NET
                   machine key, application passwords, cloud keys, ...), the kind of credential store (LSASS, SAM, NTDS.dit, ...), the kind of account
  What is it       what the subtype is: the classifier's description of the activity, or of the kind or method
  Downstream       what the attacker can do now this step has run (written by hand, in CAPABILITIES and SUBTYPE_CAPABILITIES below)
  Guidance         what to do about it once seen: what to remove, rotate or reset and where else to look (written by hand, in guidance.py)
  Prevalence       how many servers and customers it was seen on in the window, and how many distinct commands
  Hunting Guide    the Protection rules, RuntimeIOCs and RuntimeTechniques that were seen firing on this subtype in the window
                   (worked out from the data, not from a rule catalogue: a rule that never fired on it is not listed).
                   The VDL based techniques (amsi_scan, amsi_scan_detection, file_scan, file_scan_detection) list the VDL detection
                   (the identity of the technique's extra data, such as TTP/1124-A) under them. It also lists what to search for by
                   hand in the Sophos Data Lake and the Windows event journals (hunting_tips.py)

It reads the dataset that analyze.py wrote for the window (it needs no Athena access). A command is matched to a hit or a runtime
technique when it is on the same server and has the process id of a run of that command, or the same normalised command line.

Usage (Python 3.10+, standard library only):
  py impact_assessment.py runs/2026-12-10T1500Z_2026-12-11T1500Z

A dataset written before runtime techniques were pulled has no runtime_techniques.csv: run analyze.py for the window again
(the pulls already in its folder are reused; only the technique pull is new).

Output, in runs/<window>/reports/ (every name starts with the day the window ends, such as Dec14_):
  impact_assessment.md    the table
  impact_assessment.html  the same, with filters, easier to read wide
  impact_assessment.csv   the same, with every rule that covered 3% or more of the activity, not just the first eight
  impact_machines.csv     customerId, machineId, tier, category (Requiring further action / Transient activities), type, subtype: one row per machine per subtype it was seen on
The folder that holds the runs also gets global_impact_machines.csv, the same for every window analysed so far.
"""
import csv
import html
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import analyze as A
import classifier as C
import command_report as CR          # sorts commands into subtypes and names them, as the analyzer's reports do
import hunting_tips as HT            # what to search for in the Sophos Data Lake and the Windows event journals, per subtype
import guidance as GD              # what to do about each subtype
import global_impact as GI          # the document that adds up every window
import technique_notes as TN         # what each RuntimeTechnique records, whether it is generic, and the fields to hunt it with

csv.field_size_limit(2**31 - 1)

HERE = Path(__file__).resolve().parent
DETECTED_PREFIX = getattr(C, "DETECTED", "Sophos detected ")
SHOWN = 8                                      # rules per list in the report; the CSV has them all
JUDGMENTS = HERE / "judgments_reference.json"
SKIP = {"rule_hit", "dr_persist_22a"}          # not commands: a server's way into the set, and a low-severity detection
NOT_COMMANDS = {"rule_hit", "recon_burst", "dr_persist_22a"}
VDL_TECHNIQUES = {"amsi_scan", "amsi_scan_detection", "file_scan", "file_scan_detection"}   # VDL detections are reported as these
VDL_IN_EVIDENCE = re.compile(r"\(([A-Za-z0-9]+/[A-Za-z0-9_-]+)(?: - [^)]*)?\)")
GENERIC = 0.2                                  # a rule on this share of all attacker commands flags the exploit chain, not the subtype
MIN_SHARE = 0.03                               # a rule must cover this share of a subtype's commands to be listed

# Passwords on command lines are masked, and URLs and IP addresses defanged, so the report is safe to paste and share.
SECRETS = [(re.compile(r"(?i)(/u\s+\S+\s+/p\s+)(\S+)"), r"<pw>"), (re.compile(r"(?i)(-P\s+)(\"[^\"]*\"|\S+)"), r"\1<pw>"),
           (re.compile(r"(?i)(\bnet\s+user\s+\S+\s+)(\S+)(\s+/add)"), r"\1<pw>\3"),
           (re.compile(r"(?i)(password|pwd|passwd)(=|\s+)([^;\s\"']{3,})"), r"\1\2<pw>")]
URL = re.compile(r"(?i)\b(https?|ftp)://([^\s`|'\"<>)\]/?]+)")
IPV4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
WRAP = re.compile(r'^"?(?:c:\\windows\\system32\\)?cmd(?:\.exe)?"?\s+/c\s+', re.I)


def mask(text):
    for rx, rep in SECRETS:
        text = rx.sub(rep, text)
    return text


def defang(text):
    """http -> hxxp, dots in the host and in IP addresses -> [.]."""
    text = URL.sub(lambda m: m.group(1).lower().replace("tt", "xx", 1) + "://" + m.group(2).replace(".", "[.]"), text)
    return IPV4.sub(lambda m: m.group(1).replace(".", "[.]"), text)


def canon(cmd):
    """The normalised command as C.normalise makes it, but without its 300-character cap and without a leading cmd /c."""
    n = C.SPACE.sub(" ", C.NUM.sub("#", C.GUID.sub("<guid>", mask(cmd).lower()))).strip()
    return WRAP.sub("", n).strip()


def pid_of(text):
    return (text or "").strip().strip("[]")


def log(msg):
    A.log(msg)


CR.load_judgments(JUDGMENTS)                   # the MITRE rules and impact texts command_report sorts commands with
TECHNIQUES, _ = CR.mitre_names()               # MITRE technique names, for the name of a kind

# What the attacker can do now this step has run. Hand-written; edit here.
CAPABILITIES = {
    "payload_run": "The attacker can now run any code of their choosing on the server as the app-pool identity, without going through the web shell / OS command injection one command at a time. This is the foothold that everything else is built on: "
                   "implants and C2 agents, miners, credential theft tools and ransomware are all delivered this way. What the payload installed is not visible from the command line, so assume it left something behind. "
                   "It is usually followed within minutes by persistence, privilege escalation and credential theft. Patching the flaw does not remove a payload that is already running or installed.",
    "dropped_binary": "A program of the attacker's own is running on the server: a loader, an implant, a potato exploit or a miner. They are no longer limited to what the web shell / OS command injection and the system's own tools can do, and the file stays on disk "
                      "so it can be started again, by hand or from a task. Cleaning up the web shell / OS command injection alone does not remove it. The file's hash is a good lead: the same file is often used on many servers, and it can be searched for across customers.",
    "c2_beacon": "A channel for interactive remote control: the server keeps asking the attacker for commands, so they can come back at will, work from a normal console, move to other machines and keep their access after the web shell / OS command injection is gone "
                 "and after the flaw is patched. The traffic is usually ordinary HTTPS to a web host, so it looks like normal browsing to most network controls. The beacon runs as long as its process or its persistence entry does.",
    "ransomware_staging": "The victim's way of recovering has been taken away: shadow copies, backups or the Windows recovery environment are gone, so files cannot be restored from the server itself and the attacker can ask for payment. "
                          "Encryption is imminent or under way, often on many machines at once. Patching does not undo this: the backups have to be rebuilt, and restores should come from copies the attacker could not reach.",
    "ransomware": "The server's files are encrypted: an outage, data loss and extortion. The data is often stolen before it is encrypted, so assume the attacker also holds a copy and may threaten to publish it. "
                  "The encrypting program may have been started by a scheduled task or service the attacker made, so those need finding and removing, and the other machines it could reach need checking. Recovery is from backups, not from patching.",
    "exfiltration": "The attacker holds a copy of the data that was packed or uploaded: databases, configuration, site content, documents. This allows extortion and a customer data breach (with the notification duties that follow), and the data usually contains "
                    "credentials and secrets that allow further attacks. A copy that has been taken cannot be taken back, so the response is to work out what was in it and to rotate every secret that was.",
    "cryptomining": "The attacker gets free compute from the server, with a cost in performance and, on cloud servers, in bills. A miner that runs steadily shows the attacker can run and keep a program on the server, and the same access can be sold or reused for something worse. "
                    "The miner's process, its persistence and the way it got on the server all need removing; patching alone does not stop a miner that is already installed.",
    "lateral_movement": "The attacker can reach into other machines with administrator rights: spread across the network, reach the domain controller, and start ransomware on many machines at once. This turns one exploited Oracle database server into an estate-wide incident, "
                        "and patching the first server does nothing for the machines already reached. Check the target machines, not only this one, and the accounts that were used.",
    "webshell_placement": "A durable way back in that survives restarts and survives patching the original flaw: the attacker can come back and run any command until the file is found and removed. A web shell / OS command injection is also a dropper for everything else, "
                          "and several can be planted in different folders, so finding one is not proof that all are gone. Compare the site's files with a known-good copy, and review the site's logs for the pages it was used through.",
    "secret_hunting": "Passwords, API keys, connection strings, key files and the ASP.NET machine key. They give database and service access, reuse on other servers and in the cloud, and, for the machine key, a forged-ViewState route to code execution on "
                      "every server that shares it. Every secret the attacker could read stays valid until it is changed, so the fix is to rotate them, not to patch. The rows for each kind of secret say what it opens.",
    "cloud_credential_theft": "The instance's cloud identity: the attacker can act as the server's role in AWS, Azure or Google Cloud, read storage and secrets, create resources, and move from the server into the cloud account. The token itself expires within hours, "
                              "but what was done with it (new keys, new users, copied data) does not, so the cloud account's own audit log has to be reviewed, and the instance role's rights cut back.",
    "credential_dumping": "The passwords and hashes of the accounts the server knows: pass-the-hash, access to other servers and, for domain accounts, a route to domain administrator. The stolen credentials stay valid until they are changed, "
                          "so the attacker does not need the Oracle database server again to use them. The rows for each credential store say whose credentials were taken.",
    "in_memory_code": "Code is running inside the Oracle database process with no process or file to find, so it is invisible to process-based and file-based detection. A deserialization or in-memory web shell / OS command injection gives full control of the web application's identity "
                      "and lasts until the app pool recycles. It ends with a restart, but anything the attacker did with it (secrets read, files written, tasks created) does not.",
    "persistence": "Access that survives a reboot and the clean-up of the web shell / OS command injection: a scheduled task, service or Run key starts the attacker's program again. It also survives patching the original flaw, so a patched server can still be controlled. "
                   "Each entry has to be found and removed, and the program it starts treated as malware.",
    "account_creation": "A backdoor account, often an administrator or Remote Desktop user: a way to sign in over RDP, SMB or WinRM that depends on neither the web shell / OS command injection nor the exploit, and so survives patching. "
                        "The password was typed on the command line, so anyone who can read the logs can use it too. Delete the account, then look at what it did.",
    "tunnel": "A path from the internet into the internal network through this server: RDP, SMB and SQL to hosts that are not internet-facing, with the firewall bypassed because the connection leaves from inside. "
              "It lasts as long as the tunnel program runs, or its persistence entry exists, and it survives patching the original flaw.",
    "privilege_escalation_tool": "SYSTEM from the low-privilege app-pool account: the attacker can now switch off security products, dump credentials, install services and drivers, and control the whole host. The SYSTEM token ends with the process that held it, "
                                 "but what the attacker did with it (credentials taken, services installed, protection removed) does not. Look at what ran in the minutes after.",
    "defense_evasion": "Defences are down: Defender exclusions or the firewall changes let later payloads run unhindered, and cleared logs mean the trail of what happened is gone. The settings stay changed until someone puts them back, so they have to be "
                       "found and reverted, and anything that ran in the unprotected window treated as unseen.",
    "process_killing": "Security products, rival malware or the Oracle database server itself were stopped: less protection for the next payload, and room for the attacker to work. Stopped services can be restarted, but check that the protection came back, "
                       "and what ran while it was off.",
    "payload_download": "Attacker tooling is staged on the server, one command from running, and the attacker's infrastructure is reachable from it, which also shows that outbound traffic is not filtered. "
                        "Nothing was seen running the file, so the download alone does not persist, but the file can be started later and should be found, hashed and removed.",
    "internal_discovery": "A map of the domain, its trusts, its databases and neighbouring hosts: the targets for lateral movement and the accounts worth stealing. It includes Oracle-specific enumeration: other listeners, TNS services and Oracle instances the attacker can pivot to. "
                          "It is information only, and ends with the Oracle exploitation, but it shows where the attacker meant to go next, so the machines and accounts it looked at deserve a check.",
    "exploit_probe": "Proof that the exploit works and under which identity. The attacker, or an automated scanner, has code execution on the server and now knows it. The full attack usually follows within hours or days, "
                     "so a probe on a server that was later patched without further checks is the earliest warning that the server may already have been used.",
    "script_from_staging": "The attacker ran a script (.vbs, .js, .ps1, .bat, .hta) from a staging folder (C:\\\\Windows\\\\Temp, Public, or ProgramData). "
                            "Scripts in staging folders are planted there first — this means a payload was written and then executed. Treat the script as unknown malware: "
                            "recover and analyse it, check what it contacted, what files it wrote and what processes it started.",
    "recon_burst": "A full picture of the host: the users, network, services, patches and privileges that decide which escalation and next step to use. A burst of different commands in a short time points to a person, or a kit, working through a checklist, "
                   "so it is a better sign of an operator than a single command.",
    "recon": "Facts about the account, host and network used to plan the next step. Little impact alone, but it shows that someone or something has code execution on the server and is looking around.",
}


TIER_OF = {"ransomware": 1, "in_memory_code": 1, "recon": 3, "recon_burst": 3}

# What a subtype is, in more detail than the classifier's own one-line note (C.FAMILY_NOTES) and command_report's note for a kind or method
# (KIND_NOTES, SPLIT_BY_TOOL), which the other reports use. WHAT is by activity, WHAT_SUBTYPE by (activity, MITRE technique) for a kind or
# (activity, name) for a method. A subtype with no entry here uses the classifier's or command_report's own text. Hand-written; edit here.
WHAT = {
    "payload_run": "A program or script was downloaded and run. Most often this is one command that fetches and runs in a single step (PowerShell iex(irm ...), mshta, rundll32 or msiexec with a URL); otherwise a file was downloaded to a folder "
                   "such as Temp or ProgramData and started from there. The payload is not visible from the command line, so what it did has to be found from what the process did next: its child processes, its network connections and the files it wrote.",
    "dropped_binary": "A command shell started a program that sits in a folder attackers use to stage files: Temp, Public, PerfLogs or ProgramData. Legitimate software rarely runs from these folders under the Oracle database server, "
                      "and programs seen at more than a couple of customers are treated as known applications and left out, so what is left is mostly the attacker's own tools: loaders, implants, potato exploits and miners.",
    "c2_beacon": "A command that keeps going back to a remote server for instructions (a loop around DownloadString or iex, or a web client with certificate checks switched off), or a Meterpreter session that Sophos detected. "
                 "The attacker is setting up a channel for hands-on work, instead of sending one command at a time through the web shell / OS command injection.",
    "ransomware_staging": "Commands that take away the victim's way of recovering: deleting shadow copies (vssadmin, wmic shadowcopy), deleting backups (wbadmin) or switching off Windows recovery (bcdedit). "
                          "They are the usual last step before files are encrypted, so they are a strong warning even when no encryption has been seen yet.",
    "ransomware": "Sophos CryptoGuard stopped a program that was encrypting the server's files, or Sophos detected a known ransomware program such as LockBit or Mallox. The encrypting program is often not started by the Oracle database server at all "
                  "but by a scheduled task or service the attacker created, so it can sit outside the oracle.exe process tree and be found only through the detection.",
    "exfiltration": "The attacker collected data to take away, or sent it out. This covers files packed into an archive (7-Zip, rar, Compress-Archive), a database dumped into a staging folder or into the website's own folder, "
                    "and files uploaded to a remote server (curl, rclone, FTP and similar). Some data is returned through the web shell / OS command injection's own output, encoded, so only the encoding step shows in the command line.",
    "cryptomining": "A cryptocurrency miner (such as XMRig) was started, the server was pointed at a mining pool, or Sophos detected a miner. Mining is a quiet, profitable use of a compromised server and is common after the exploit. "
                    "It also shows that the attacker has a stable way to run and keep a program on the server.",
    "lateral_movement": "The attacker ran commands on, or copied files to, other machines in the network, using PsExec, WMI, WinRM or PowerShell remoting, admin shares (C$, ADMIN$), remote scheduled tasks or remote desktop. "
                        "It needs credentials with rights on the other machine, so it nearly always follows credential theft.",
    "persistence": "The attacker made a program start again by itself: a scheduled task or a Windows service that points at a staging folder (ProgramData, Public, Temp, AppData), or a value in a Run registry key. "
                   "Only entries that point at a staging folder are counted, which keeps out the many legitimate tasks and services that ordinary software creates.",
    "account_creation": "The attacker added a local user, or put one in the Administrators or Remote Desktop Users group (net user /add, net localgroup, New-LocalUser). The password is normally typed on the command line, so it can be read from the logs.",
    "tunnel": "The attacker opened a tunnel or port forward from the server back to themselves, with ngrok, frp, chisel, plink, ssh -R, cloudflared or netsh portproxy. A tunnel carries the attacker's traffic out through the server's own "
              "outbound connection, so it works even where nothing can connect in to the server.",
    "webshell_placement": "The attacker wrote or renamed a web page (.aspx, .ashx or similar) on the site, tested which web folders they can write to, or Sophos detected a web shell / OS command injection file. A web shell / OS command injection is a page that runs whatever it is sent, "
                          "so it gives the attacker a way back in that is separate from the exploit.",
    "credential_dumping": "The attacker copied the places where Windows keeps passwords: LSASS memory, the SAM and SECURITY registry hives or the Active Directory database (NTDS.dit), or ran a password-dumping tool such as Mimikatz or LaZagne "
                          "(or Sophos detected one). It usually needs SYSTEM rights, so it often follows a privilege escalation tool. The rows for this activity say which store was taken.",
    "secret_hunting": "The attacker looked for passwords and keys left on the server: in the site's configuration files (web.config, appsettings.json, applicationHost.config), environment variables, saved Windows logons, the registry, "
                      "and private key or cloud credential files. Most of these commands only search or print, so whether anything was found is not visible from the command line. The rows for this activity say which kind of secret was searched for.",
    "cloud_credential_theft": "The attacker asked the cloud provider's metadata service for the access token the server uses in the cloud: 169.254.169.254 on AWS and Azure, metadata.google.internal on Google Cloud. Only a process on the server itself "
                              "can make this request, which is why it is done through the web shell / OS command injection. One command often tries all three providers.",
    "defense_evasion": "The attacker weakened the protection on the server: Defender exclusions or features switched off (Add-MpPreference, Set-MpPreference), the Windows firewall turned off or opened with a new rule (netsh advfirewall), "
                       "or the event logs cleared (wevtutil cl, Clear-EventLog).",
    "process_killing": "The attacker stopped programs (taskkill, Stop-Process) or services (net stop, sc stop): security products, other attackers' download tools and miners, or the Oracle database server itself. "
                       "It counts only on a server with another activity, because applications stop their own processes in the same way.",
    "privilege_escalation_tool": "The attacker ran a potato tool or PrintSpoofer to go from the website's limited account (the app-pool identity) to full control of the server (SYSTEM). These tools trick a service that runs as SYSTEM "
                                 "into connecting to the attacker, then use its token. The rows for this activity say which method.",
    "payload_download": "A program or script was downloaded to the server, but nothing was seen running it. The source was a public IP address or a throw-away host such as a Cloudflare tunnel, the file was written out in base64 pieces, "
                        "or it is malware that Sophos blocked in the Oracle database server or in a staging folder. A download that was blocked or never run still shows that the attacker's server can be reached from this one.",
    "internal_discovery": "The attacker looked beyond the server: listed domain admins and domain trusts (net group, nltest), swept the network with ping, queried databases (sqlcmd), or enumerated other Oracle listeners and TNS services (lsnrctl, tnsping). It points the attacker at the next machines and the Oracle instances worth taking.",
    "exploit_probe": "A command shaped by exploit tooling that checks whether the exploit worked: echoing a marker string, asking for a sum (set /a), or writing output to a temp file to read back. It is usually the first thing seen on a server, "
                     "from a scanner or from an operator testing a new target, and says nothing yet about what the attacker wants.",
    "script_from_staging": "The attacker ran a script (.vbs, .js, .ps1, .bat, .hta) from a staging folder (C:\\\\Windows\\\\Temp, Public, or ProgramData). "
                            "Scripts in staging folders are planted there first — this means a payload was written and then executed. Treat the script as unknown malware: "
                            "recover and analyse it, check what it contacted, what files it wrote and what processes it started.",
    "recon_burst": "Three or more different recon commands (whoami, ipconfig, systeminfo, net user and the like) within ten minutes on one server. One recon command can be a scanner or an application; several different ones in a short time look like a person, "
                   "or a kit working through a checklist.",
    "recon": "A single recon command, such as whoami or ipconfig. On its own it is weak evidence: it is what exploit tools run to confirm they have code execution, and what some applications run too.",
    "in_memory_code": "Sophos AmsiGuard blocked attacker code running inside the Oracle database server process (oracle.exe) itself. In-memory web shell / OS command injections and deserialization exploits work this way: they start no new process and write no file, "
                      "so the command-line and file-based rows do not see them.",
}
WHAT_SUBTYPE = {
    ("persistence", "T1053.005"): "Creates a scheduled task (schtasks /create, Register-ScheduledTask) whose program is in a staging folder: ProgramData, Public, Temp or AppData. The task can run at boot, at logon, on a timer, or once as SYSTEM. "
                                  "A task named like a Windows component (under \\Microsoft\\Windows\\) is a common way to hide among the real ones.",
    ("persistence", "T1543.003"): "Creates a Windows service (sc create, New-Service) whose program is in a staging folder: ProgramData, Public, Temp or AppData. A service starts at boot, normally as SYSTEM, and can be set to restart if it stops.",
    ("persistence", "T1547.001"): "Sets a value under a CurrentVersion\\Run registry key (reg add ... /v), so that a program in a staging folder starts at every logon.",
    ("defense_evasion", "T1562.001"): "Adds Microsoft Defender exclusions (Add-MpPreference -ExclusionPath or -ExclusionProcess), turns Defender features off or adds exclusions with Set-MpPreference, or Sophos detected an AMSI bypass or an antivirus killer. "
                                      "Exclusions are usually added for the folder the attacker's tools are in, just before they are run.",
    ("defense_evasion", "T1562.004"): "Changes the Windows firewall with netsh advfirewall: turns it off, or adds a rule that allows a program or a port.",
    ("defense_evasion", "T1070.001"): "Clears Windows event logs (wevtutil cl, Clear-EventLog), usually Security, System or PowerShell, to remove the record of what the attacker did.",
    ("lateral_movement", "T1569.002"): "Names PsExec or PAExec, or controls a service on another machine (sc \\\\machine create or start). PsExec copies a small service to the other machine and runs the command through it, as SYSTEM.",
    ("lateral_movement", "T1047"): "Runs a command on another machine through WMI (wmic /node:, Invoke-WmiMethod -ComputerName, wmiexec). It needs only the RPC and WMI ports, writes no file on the target by default, and the command starts there as a child of WmiPrvSE.exe.",
    ("lateral_movement", "T1021.006"): "Runs commands on another machine through PowerShell remoting or WinRM (Invoke-Command, Enter-PSSession, New-PSSession, winrs). The credentials are often built into the command as a PSCredential made from a plain password.",
    ("lateral_movement", "T1021.002"): "Connects to another machine's C$ or ADMIN$ admin share (net use), or copies files to it. Writing to an admin share needs administrator rights on the other machine, so a success means the credentials already work there.",
    ("lateral_movement", "T1021.001"): "Opens a remote desktop session to another machine (mstsc /v:).",
    ("lateral_movement", "T1053.005"): "Creates, runs or queries a scheduled task on another machine (schtasks /s). The task runs the attacker's command there with the rights of the account that was given.",
    ("lateral_movement", "T1021"): "Reaches another machine with a remote-execution tool such as Impacket (psexec.py, wmiexec.py, smbexec.py) or CrackMapExec, or Sophos detected one.",
    ("privilege_escalation_tool", "DCOM Abuse"): "Runs a tool that tricks a DCOM service running as SYSTEM into connecting to the attacker's own listener, and takes its SYSTEM token: GodPotato, JuicyPotato or RoguePotato. Or Sophos detected one (ATK/GPotato).",
    ("privilege_escalation_tool", "Print Spooler Abuse"): "Runs a tool that makes the print spooler service connect to the attacker's named pipe, and takes its SYSTEM token: PrintSpoofer or BadPotato. Or Sophos detected one (ATK/PrintSpoo). "
                                                         "Turning off the Print Spooler service on the Oracle database server stops this method.",
    ("privilege_escalation_tool", "EFS Abuse"): "Runs a tool that makes the Windows file-encryption (EFS) service connect to the attacker's named pipe, and takes its SYSTEM token: EfsPotato. Or Sophos detected one (ATK/EfsPotato).",
    ("privilege_escalation_tool", "Several Methods"): "Runs SweetPotato, a tool that tries DCOM, the print spooler and EFS in turn until one gives it a SYSTEM token, so it does not depend on one service being available.",
    ("privilege_escalation_tool", "Privilege Check"): "Checks whether the app-pool account holds SeImpersonatePrivilege, the right every potato tool needs (whoami /priv | findstr SeImpersonate). No tool was run in the command, "
                                                     "but the check usually comes just before one is.",
    ("privilege_escalation_tool", "Other Potato Tool"): "Sophos detected a potato tool that none of the rows above names (such as ATK/SharpPot).",
}

# What the attacker can do now a subtype has run, for the kinds and methods command_report splits an activity into (the activity's own
# text, in CAPABILITIES, covers the rest). Hand-written; edit here. Keys: (activity, MITRE technique) for a kind, (activity, name) for a method.
SUBTYPE_CAPABILITIES = {
    ("persistence", "T1053.005"): "A scheduled task starts the attacker's program on a timer, at boot or at logon, so access comes back after a reboot and after the web shell / OS command injection is removed, until the task itself is deleted. "
                                  "A task set to run as SYSTEM gives the attacker SYSTEM rights each time it fires. It survives patching the flaw. List the tasks (schtasks /query) and remove the one that points at a staging folder, then deal with the program it starts.",
    ("persistence", "T1543.003"): "A Windows service starts the attacker's program at boot, often as SYSTEM, and can restart it if it is stopped. Access survives reboots, clean-up of the web shell / OS command injection and patching, and a service running as SYSTEM gives the attacker SYSTEM rights. "
                                  "Remove the service and the program file; a stopped service can be started again by the attacker.",
    ("persistence", "T1547.001"): "A Run key starts the attacker's program every time a user signs in, so access survives reboots and patching but only comes back when someone signs in, and then with that user's rights. "
                                  "It is less reliable for the attacker than a task or service, which is why it is often used as a second way back in. Delete the value and the program it points at.",
    ("lateral_movement", "T1569.002"): "A service created on another machine runs the attacker's command, normally as SYSTEM. With administrator rights there, the attacker controls that machine and can go on to the next one. "
                                       "The service entry and the program it started are left on the target, so check the target machines for new services as well as this server.",
    ("lateral_movement", "T1047"): "Commands run on another machine through WMI with stolen administrator credentials: remote control of the target with no file to find and no sign-in session to spot. "
                                   "It is quiet, so the evidence is on the target (WmiPrvSE.exe starting processes, Security 4624 type 3) and not on this server, and the credentials that were used must be treated as stolen.",
    ("lateral_movement", "T1021.006"): "A remote PowerShell session on another machine: interactive control with the stolen credentials, and the same route onward to more machines. "
                                       "PowerShell logging on the target (Operational 4104, Windows PowerShell 400) shows what was run, if it is on.",
    ("lateral_movement", "T1021.002"): "The attacker can copy tools to another machine's C$ or ADMIN$ share and run them there. This is the usual route for spreading a payload, or ransomware, across a network. "
                                       "A success means the credentials have administrator rights on the target, so that machine, and every other machine those credentials open, needs checking.",
    ("lateral_movement", "T1021.001"): "A Remote Desktop session on another machine: a full interactive desktop with the stolen credentials, in a form that blends with administrators' own work. "
                                       "The sign-in (Security 4624 type 10 on the target) is the evidence, and the target's own tools, browser and saved sessions are now open to the attacker.",
    ("lateral_movement", "T1053.005"): "A scheduled task created on another machine runs the attacker's code there with the account's rights. It is a common way to start ransomware on many machines at once, and the task stays on the target "
                                       "until it is deleted, so it also acts as persistence there.",
    ("lateral_movement", "T1021"): "Another machine is reached with a remote-execution tool such as Impacket or CrackMapExec: the attacker can run commands on it and spread further with the stolen credentials. "
                                   "These tools are built for sweeping a whole network, so expect more machines than the one that was named.",
    ("defense_evasion", "T1562.001"): "Defender skips the attacker's files and folders, or parts of it are off, so their tools can run with no block and no alert. The exclusion stays in the Defender settings after the web shell / OS command injection and the flaw are gone, "
                                      "so it is a standing blind spot until it is removed. List the exclusions (Get-MpPreference) and check what has been in the excluded folder.",
    ("defense_evasion", "T1562.004"): "The firewall lets in connections it blocked before, such as remote logins, so the attacker can reach the server directly without the website. The rule stays until it is removed and survives patching. "
                                      "List the firewall rules and look for new allow rules and for profiles that are off.",
    ("defense_evasion", "T1070.001"): "The Windows event logs are wiped, so what the attacker did before is harder to trace and later steps leave less evidence. Nothing is left running, but the lost records cannot be recovered from the server: "
                                      "look for the same events in the data lake, a log forwarder or a backup, and treat the time before the clear as unknown. Security 1102 and System 104 record the clear itself.",
    ("privilege_escalation_tool", "DCOM Abuse"): "The website's account becomes SYSTEM through a DCOM service (GodPotato, JuicyPotato, RoguePotato). With SYSTEM the attacker controls the whole server: they can dump passwords, switch off protection, install services and read any file. "
                                                 "The token ends with the process, so look at what was run as SYSTEM straight after.",
    ("privilege_escalation_tool", "Print Spooler Abuse"): "The website's account becomes SYSTEM through the print spooler (PrintSpoofer, BadPotato), with the same result: full control of the server. It needs the Print Spooler service to be running, "
                                                         "so turning that service off on Oracle database servers stops this method. Look at what was run as SYSTEM straight after.",
    ("privilege_escalation_tool", "EFS Abuse"): "The website's account becomes SYSTEM through the Windows file-encryption service (EfsPotato), with the same result: full control of the server. Look at what was run as SYSTEM straight after.",
    ("privilege_escalation_tool", "Several Methods"): "SweetPotato tries DCOM, the print spooler and EFS in turn, so it reaches SYSTEM on more servers than a tool that has one method, including those where the spooler has been turned off. "
                                                     "Treat a server where it ran as one the attacker controls fully.",
    ("privilege_escalation_tool", "Privilege Check"): "The attacker found out whether the website's account holds SeImpersonatePrivilege, the right every potato tool needs. A yes usually comes just before one is run; most app-pool accounts do hold it. "
                                                      "No tool has run yet, so this is a warning and not a loss, but look for a potato tool on the same server shortly after.",
    ("privilege_escalation_tool", "Other Potato Tool"): "A potato tool that Sophos detected but that none of the methods above names. If it worked, the attacker is SYSTEM and controls the server, with the same consequences as the named methods. "
                                                        "If it was blocked, the attempt still shows what the attacker was trying.",
}


# Activities the classifier gives one tier and one row, but whose commands differ a lot in what they give the attacker: what was
# stolen, or what account was made. Each is split by what the command shows (decoded, lower-cased, as the classifier reads it).
# A command that shows several (a findstr over config files for a machineKey and a password) counts under each one it shows;
# one that shows none counts under "Other". Entries are (id, name, pattern, what it is, what it gives the attacker). The id is the key of
# the subtype's searches in hunting_tips.py. Hand-written; edit here.
SPLITS = {
    "secret_hunting": [
        ("machine_key", "ASP.NET machine key",
         r"machinekey|validationkey|decryptionkey|machine\.config",
         "Reads or searches for the ASP.NET machineKey: the validationKey and decryptionKey that Oracle uses to sign and encrypt ViewState and authentication cookies. The commands read machine.config or a site's web.config, or run findstr for machinekey, validationkey or decryptionkey. A key can be set for the whole server (machine.config), for one site (web.config) or generated automatically, so which key was exposed depends on how the server is configured.",
         "The key that signs and encrypts ViewState and forms-authentication cookies. With it the attacker can forge a ViewState that every server sharing the key will accept and deserialize, which is remote code execution again, with no web shell / OS command injection, no file written and no flaw to patch. The key stays valid until it is rotated on every server and site that shares it (a web farm shares one by design), and anyone who has a copy of a web.config from a repository or a backup holds it too, so patching the original flaw does not end this. Rotate the key everywhere it is used, and look in the process starts for children of oracle.exe that no web shell / OS command injection explains."),
        ("app_config", "Application passwords and connection strings",
         r"web\.config|appsettings|connectionstrings?\b|findstr[^|&]{0,200}(password|passwd|pwd|secret)|\bsettings\.(txt|config)|\.env\b|database_url",
         "Reads a web.config, appsettings or other configuration file, or searches the site's files for words such as password, connectionString, pwd or secret (findstr /s /i /m over c:\\inetpub and ProgramData is typical). Configuration files are where applications keep database logins and service passwords, and the app-pool account can read them, so the web shell / OS command injection needs no further rights. The command shows what was searched for, not whether anything was found.",
         "The logins the application uses: database accounts, service-account passwords, mail and back-end credentials. The attacker can sign in to the database and the services behind the site directly, from anywhere that can reach them, read or change the application's data, and try the same passwords on other systems, where reuse is common. These credentials stay valid until they are changed, whatever is done to the Oracle database server, so the response is to change them (and the connection strings that hold them), then review the database's and services' own logs for sign-ins from outside the Oracle database server."),
        ("iis_config", "Oracle app pool and site credentials",
         r"appcmd(\.exe)?\"?\s+list\s+(apppools?|vdirs?|apps?|sites?)\b.{0,160}/text|applicationhost\.config|processmodel|identitytype|inetsrv\\config",
         "Reads applicationHost.config, or lists app pools, sites and virtual directories with appcmd (appcmd list apppool /text:* prints every setting of every app pool). This file holds each site's bindings and physical paths, the identity of each app pool (and its password when it runs as a custom account), and the logins that virtual directories use to reach remote shares. Many of these commands only list sites and paths, which is discovery as much as theft.",
         "The account every app pool runs as and its password when it is a custom account, the logins virtual directories use to reach remote shares, and a map of every site, binding and path on the server, which also lists the other applications to attack. A domain service account found here can open the rest of the network. The passwords stay valid until they are changed: reset the custom app-pool and virtual-directory accounts, and check where else they are used."),
        ("windows_creds", "Saved Windows logons",
         r"cmdkey|winlogon|reg(\.exe)?\"?\s+query\s.{0,120}/f\s+\"?pass|appdata\\local\\microsoft\\credentials|vaultcmd|security\\policy\\secrets",
         "Lists the logons Windows has saved (cmdkey /list), reads the Winlogon key (where AutoAdminLogon can keep a password in clear), reads the LSA secrets key (HKLM\\SECURITY\\Policy\\Secrets), or looks in the Credential Manager folders and vaults. cmdkey /list shows only the target names and user names, not the passwords, but those say which accounts and which machines to go after next.",
         "The accounts this server holds a saved password for: remote shares, other servers and Remote Desktop targets, plus an auto-logon account whose password may be stored in clear, and the service-account passwords in the LSA secrets. It names the next machines to reach and the accounts to use there, and saved logons can be used from the server itself without knowing the password. Treat each listed account as exposed and change its password."),
        ("cloud_keys", "Cloud access keys and CLI credentials",
         r"\.aws\b|aws_access|aws_secret|\bakia|\\gcloud|\\\.azure|application_default_credentials",
         "Reads the credential files of cloud command-line tools: .aws\\credentials for each user and for SYSTEM (C:\\Windows\\System32\\config\\systemprofile), the gcloud and Azure CLI folders, or searches files for AWS key names (aws_access_key_id, aws_secret_access_key, keys that start AKIA). These are long-lived keys that an administrator created, unlike the short-lived token the metadata service hands out.",
         "Long-lived cloud keys that work from anywhere, unlike a metadata-service token that expires within hours. The attacker acts as that user or role in the cloud account: reads storage and secrets, creates resources, and can make keys and users of their own, so the compromise outlives the Oracle database server and the fix. The keys must be revoked and replaced, the account's audit log reviewed from the first possible use, and any keys, users or roles created since removed."),
        ("api_keys", "API keys and tokens",
         r"api[_-]?key|\baiza|gocspx|\bsk-|gsk_|xai-|openai|access_token|\btoken\b|x-auth-key|cloudflare|dnspod",
         "Searches the site's files for API keys and tokens, by the name of the setting (apikey, api_key, secret, token) or by the start of a well-known key format (AIza for Google, GOCSPX, sk- and gsk_ for AI services, xai-, Cloudflare and DNS-provider keys). Source files, script bundles (.js) and configuration files are searched, because developers often write keys into them.",
         "Access to the third-party services the app uses: payment, e-mail, SMS, AI, DNS and source-hosting accounts. The attacker can run up costs at the victim's expense (AI and SMS services are common targets), read or change the data held there, send mail and messages as the victim, or change DNS records for the victim's domain. Each key stays valid until it is revoked at the provider, so the fix is to revoke and replace each key and check the provider's usage log."),
        ("private_keys", "Private keys and certificates",
         r"\bid_rsa\b|\.(ppk|pem|pfx|p12)\b|[\\/:*]\*?\.key\b",
         "Searches the disk, and inside the .zip and .rar archives on it, for private key and certificate files: .pem, .ppk (PuTTY), .pfx and .p12 (certificate with its key), .key, and id_rsa (OpenSSH). Looking inside backup archives matters because old copies of a site often keep keys that were later removed from the live server.",
         "SSH logins to other servers (.ppk, id_rsa), which usually work with no password, and TLS certificates and signing keys (.pfx, .pem) that let the attacker impersonate the site or decrypt its traffic. Code-signing keys let them sign malware as the victim. Keys and certificates stay valid until they are revoked or replaced, so each one found has to be replaced and removed from the servers that trust it."),
        ("env_vars", "Environment variables",
         r"get-childitem\s+env:|\bset\s*\|\s*findstr|getenvironmentvariable|printenv",
         "Lists the environment variables (Get-ChildItem env:, set | findstr). Applications deployed from containers, pipelines or cloud platforms often receive their secrets this way instead of in a configuration file: database URLs, cloud keys, tokens and signing secrets.",
         "The secrets handed to the app through its environment: database URLs, cloud keys, tokens and signing secrets. They give the same access as the configuration files would have, and for a site deployed from a pipeline they can include keys with wide rights. Whatever the list showed is exposed until it is changed, so compare it with what the app is given and rotate it."),
        ("remote_tools", "Remote-access client settings",
         r"splashtop|simontatham|\.rdp\b|winscp|filezilla|mremoteng|teamviewer",
         "Reads the saved sessions or logins of remote-access and file-transfer tools: Splashtop, PuTTY (HKCU\\Software\\SimonTatham\\PuTTY), WinSCP, FileZilla, TeamViewer and RDP (.rdp) files. These hold the names of the hosts the administrators connect to and often the user name, a saved password or a key.",
         "The hosts the administrators connect to and, often, their saved logins and keys: a list of the next targets, and ways in that look like normal administration, because they use the same tools and accounts. Treat the accounts and the remote hosts named as exposed, and reset the saved passwords."),
        ("other", "Other secret search", None,
         "Looks for secrets in a way that none of the rows above names: a search of the server for credential-like words or files that the patterns do not match. The activity's own description says what the whole group covers.", None),
    ],
    "credential_dumping": [
        ("lsass", "LSASS memory",
         r"lsass|sekurlsa|comsvcs(\.dll)?.{0,40}minidump|nanodump|dumpert|pypykatz|out-minidump",
         "Dumps or reads the memory of lsass.exe, the process that holds the credentials of everyone signed in. The usual ways are rundll32 with comsvcs.dll MiniDump, procdump with lsass as the target, Mimikatz (sekurlsa), nanodump, dumpert, or pypykatz on a saved dump. Dumping LSASS needs SYSTEM or debug rights, so it is typically preceded by a potato tool or a service running as SYSTEM, and the dump file is then taken off the server and read elsewhere.",
         "The passwords, NTLM hashes and Kerberos tickets of everyone who has signed in to the server since it started, domain and administrator accounts included. Hashes work for pass-the-hash without cracking, so the attacker can reach every machine those accounts can, and a domain administrator who signed in to the server in that time hands over the domain. The credentials stay valid until the passwords are changed, whatever is done to the Oracle database server. Reset every account that signed in to the server, starting with the privileged ones, and look for their use from this server's address."),
        ("sam", "Local account hashes (SAM hive)",
         r"hklm\\sam\b|samdump",
         "Saves the SAM registry hive (reg save hklm\\sam), which holds the local accounts' password hashes. It is almost always saved with the SYSTEM hive, which holds the key needed to read it, and often with the SECURITY hive. The files are written to a staging folder, often with an innocent name and extension such as .dat or .hiv, and taken away to be read elsewhere. It can also be run from a scheduled task or through SQL Server's xp_cmdshell, to run as SYSTEM.",
         "The NTLM hash of every local account, the built-in Administrator included. Where local administrator passwords are reused across servers (one image, one script) the hash gives administrator on all of them, with no need to crack it, and weak passwords can be cracked offline. The hashes stay valid until the passwords are changed. Reset the local administrator passwords, make them unique per machine (LAPS), and check the other servers that shared them."),
        ("security", "LSA secrets and cached domain logons (SECURITY hive)",
         r"hklm\\security",
         "Saves the SECURITY registry hive (reg save hklm\\security) or reads its secrets key (HKLM\\SECURITY\\Policy\\Secrets). The hive holds the LSA secrets, which are the passwords Windows has to keep in a recoverable form, and the cached domain logon hashes. It is saved with the SYSTEM hive, which holds the key to read it.",
         "Service-account passwords the Service Control Manager keeps in clear, the machine account password, auto-logon passwords, scheduled-task passwords, and the cached domain logon hashes of users who signed in here. A service account with domain rights is the usual prize, and its password works from anywhere. Reset every account that services or tasks on the server run as, and treat the cached domain users as exposed."),
        ("ntds", "Active Directory database (NTDS.dit)",
         r"ntdsutil|ntds\.dit|shadowcopy.{0,60}ntds",
         "Copies the Active Directory database (ntdsutil ifm, or a shadow copy of ntds.dit with the SYSTEM hive). The database is only on domain controllers, so this means the attacker is on a domain controller (or holds a backup of one) and the exploited Oracle database server was a way to it. The files are then taken away and read offline.",
         "Every account in the domain with its password hash, krbtgt included: the attacker can forge Kerberos tickets for any user (a golden ticket) and keep domain administrator rights until krbtgt is reset twice. This is the worst outcome on the list, and a patched Oracle database server does nothing about it. It calls for a full domain recovery plan: reset krbtgt twice, reset all privileged accounts, and review the domain for backdoors."),
        ("tool", "Credential-theft tool (Mimikatz, LaZagne)",
         r"mimikatz|lazagne|sharpkatz|pypykatz|gsecdump|pwdump",
         "A known credential theft tool was named in a command line, or Sophos detected one: Mimikatz, LaZagne, SharpKatz, pypykatz, pwdump and similar. The tools differ in what they read: Mimikatz and SharpKatz read LSASS and other Windows stores, LaZagne reads the passwords saved by browsers, mail clients and administration tools. A detection on the file does not show whether the tool ran, only that it was there.",
         "Depends on the tool: Mimikatz usually reads LSASS (passwords and hashes of everyone logged on) and can do much more, LaZagne reads the passwords saved by browsers, mail clients and admin tools. If the tool ran, treat every account used on the server, and every password saved by a user who signed in there, as stolen. If it was only detected, the file shows the attacker's intent and where they were heading."),
        ("procdump", "Process memory dump (procdump, createdump)",
         r"procdump|createdump",
         "Writes a memory dump of a process that is not named as LSASS (procdump -ma, createdump). The process can be oracle.exe, which holds the site's keys and connection strings in memory, sqlservr.exe, or any other; the target is given as a process id, so the command alone does not say which. Administrators use these tools to debug Oracle too, so check who ran it and what started it.",
         "A process's memory holds what it was using: for oracle.exe the site's keys, tokens, session data and connection strings, for SQL Server credentials and data. The dump file is a way to take them away, and secrets in memory are in clear. If the dump was the attacker's, treat the secrets of the dumped process as stolen and check that the file was removed."),
        ("boot_key", "SYSTEM hive (boot key)",
         r"hklm\\system\b",
         "Saves the SYSTEM registry hive on its own (reg save hklm\\system), with no SAM or SECURITY hive in the same command. The SYSTEM hive holds the boot key that is needed to decrypt the other two.",
         "The boot key that decrypts the SAM and SECURITY hives. On its own it gives no passwords, but it is the second half of a hive theft: look for a SAM or SECURITY save before or after it, possibly under another name or from another process, and treat the server as having lost its local hashes and LSA secrets until shown otherwise."),
        ("other", "Other credential theft", None,
         "Looks like credential dumping in a way that none of the rows above names. The activity's own description says what the whole group covers.", None),
    ],
    "account_creation": [
        ("local_account", "Local account created",
         r"net1?(\.exe)?\s+user\s+\S+\s+\S*\s*/add|new-localuser",
         "Creates a local user: net user <name> <password> /add (or net1 user), or PowerShell New-LocalUser. This only makes the account; it has no special rights until it is put in a group, which is usually the next command (see the rows below). The password is on the command line and so is recorded in the process logs. A potato tool is often used to run the command, since creating an account needs administrator rights.",
         "A sign-in of the attacker's own that depends on neither the web shell / OS command injection nor the exploit, so it survives patching. On its own the account has no rights, so look for the group change that follows. The password is on the command line, so anyone with access to the logs can use it too. Delete the account, and look at everything it did: its sign-ins, its profile folder and the processes it ran."),
        ("admin_group", "Added to local Administrators",
         r"localgroup\s+\"?(administrators|administrateurs|administratoren|administradores)\"?\s+\S+\s+/add|add-localgroupmember.{0,60}administrators",
         "Adds an account to the local Administrators group (net localgroup administrators <name> /add, Add-LocalGroupMember). The group name is translated on some systems (Administrateurs, Administratoren), and the pattern accepts those. It is usually the account the previous row created, but it can be an existing account, such as a service account the attacker already controls.",
         "Full control of the server through a sign-in of the attacker's own (RDP, SMB or WinRM as administrator). It survives patching, a restart and the removal of the web shell / OS command injection, and lets the attacker dump credentials, install services and turn off protection. It also makes the server a place to launch lateral movement from. Remove the account from the group (and delete it if it is the attacker's), then review what it did."),
        ("rdp_group", "Added to Remote Desktop Users",
         r"localgroup\s+\"?remote desktop users\"?\s+\S+\s+/add|add-localgroupmember.{0,60}remote desktop",
         "Adds an account to Remote Desktop Users (net localgroup \"remote desktop users\" <name> /add), so that it can sign in over RDP without being an administrator. Attackers do this when the server has RDP open to the internet or to a VPN, or together with a tunnel.",
         "An interactive desktop on the server as an ordinary user, if RDP can be reached: a way back in that looks like normal use, and a place to run tools from. The account is often given more rights soon after, or used with a potato tool, so check for a group change on the same account. Review where RDP is reachable from, and the account's sign-ins (Security 4624 type 10)."),
        ("domain", "Domain account or group change",
         r"net1?(\.exe)?\s+(user|group)\s.{0,100}/add.{0,40}/domain|/domain.{0,40}/add",
         "Creates a domain user or adds one to a domain group (net user /add /domain, net group \"domain admins\" /add /domain). It has to run on a domain-joined machine with domain administrator rights, so it shows that the attacker already holds domain credentials.",
         "A foothold that works on every machine in the domain and survives the patching of this server. It needs domain administrator rights, so it also shows the attacker already holds domain credentials, and the change is replicated to every domain controller. Remove the account and the group membership, review the domain's privileged groups, and treat the credentials that made the change as stolen."),
        ("disguised", "Account disguised as a system or service account",
         r"net1?(\.exe)?\s+user\s+\"?(NAME)\"?\s.{0,120}/add|localgroup\s+\"?[^\s\"]+\"?\s+\"?(NAME)\"?\s+/add|new-localuser\s.{0,40}-name\s+['\"]?(?!\$)(NAME)['\"\s]",
         "The name looks like a machine or system account: it ends in $ (the form computer accounts have) or is svchost, lsass, services, mssql and the like, which a real person's account would not be called. The command is otherwise the same as in the rows above (create, or add to a group). The name is chosen to be missed in a quick review of the account list.",
         "An account made to be missed in a review of the user list. A name ending in $ looks like a computer account and is skipped by some tools and reviews; one called svchost looks like a process. It shows an operator who is trying to stay unnoticed and who is likely to have other hidden entries: look for sibling accounts, services and tasks with similar names. Delete the account and review what it did."),
        ("other", "Other account change", None,
         "Looks like an account being created or changed in a way that none of the rows above names. The activity's own description says what the whole group covers.", None),
    ],
}
DISGUISED_NAMES = r"[\w.-]*\$|svchost|lsass|csrss|winlogon|wininit|services|system|sqlservr|mssql\w*|iisadmin|defaultapppool|wuauserv|taskhost\w*"
SPLITS = {f: [(i, name, re.compile(rx.replace("NAME", DISGUISED_NAMES)) if rx else None, what, gains) for i, name, rx, what, gains in rows]
          for f, rows in SPLITS.items()}

# What survives the patch. A "Requiring further action" activity leaves something that stays a threat once the vulnerability is patched
# and the Oracle database server restarted: a way back in, a secret that still works, a foothold on other machines, or damage that patching does not undo.
# A "Transient" one is over with the patch and a restart: it only gives the attacker information, or acts while they hold the web shell / OS command injection.
FURTHER, TRANSIENT = "Requiring further action", "Transient activities"
TRANSIENT_FAMILIES = {"exploit_probe", "recon", "recon_burst", "internal_discovery", "payload_download", "in_memory_code", "privilege_escalation_tool", "process_killing"}
TRANSIENT_SUBTYPES = {("defense_evasion", "T1070.001")}        # cleared logs: evidence is lost, but nothing is left running
CATEGORY_NOTES = {
    FURTHER: "These leave something that is still a threat once the vulnerability is patched and the Oracle database server restarted: a way back in (web shell / OS command injection, scheduled task, service, account, tunnel, implant), "
             "a secret or credential that still works until it is changed, a foothold on other machines, or damage that patching does not undo. Each needs its own response: remove it, rotate it, "
             "or restore from backup. `payload_run` and `dropped_binary` are here because what the payload installed is not known from the command.",
    TRANSIENT: "These are over once the vulnerability is patched and the Oracle database server restarted. They give the attacker information, or act in memory or as a process only while they hold the web shell / OS command injection "
               "(a privilege escalation tool's SYSTEM token ends with its process, code in the worker ends when the app pool recycles, a download does nothing until it is run). "
               "They still show that an attacker was on the server, so what they were doing next is worth checking.",
}


def category_of(key):
    f, sub = key
    return TRANSIENT if f in TRANSIENT_FAMILIES or key in TRANSIENT_SUBTYPES else FURTHER


# --------------------------------------------------------------------------------------------------
# Load the dataset and match commands to hits and runtime techniques
# --------------------------------------------------------------------------------------------------
class Data:
    pass


def load(dataset):
    d = Data()
    d.hosts = {r["endpoint_id"]: r for r in A.read_csv(dataset / "hosts.csv")}
    d.activity = list(A.read_csv(dataset / "activity.csv"))

    # which process ids ran which command on which server
    pids = defaultdict(set)
    n = 0
    for r in A.read_csv(dataset / "descendants.csv"):
        pid = pid_of(r.get("sophos_pid"))
        if pid:
            pids[(r["endpoint_id"], C.normalise(r.get("process_command_line") or r.get("process_path") or ""))].add(pid)
        n += 1
    log(f"  {n:,} Oracle database process rows")

    # hits, three indexes: process id, normalised command, server
    hit_pid, hit_norm, hit_server = defaultdict(list), defaultdict(list), defaultdict(list)
    d.rule_info = {}                  # per rule: the queries it came from, its severities, whether it ever blocked
    n = 0
    for r in A.read_csv(dataset / "hits.csv"):
        sev = int(r.get("ioc_severity") or 0)
        query = r.get("query_name") or ""
        blocking = query == "sophos_detections_windows" and r.get("monitor_mode") == "0"
        h = {"ep": r["endpoint_id"], "pid": pid_of(r.get("sophos_pid")), "rule": r.get("ioc_detection_id") or r.get("detection_name") or "unknown",
             "name": r.get("detection_name") or "", "norm": C.normalise(r["cmdline"]) if r.get("cmdline") else ""}
        info = d.rule_info.setdefault(h["rule"], {"queries": Counter(), "sev": Counter(), "blocking": False})
        info["queries"][query] += 1
        info["sev"][sev] += 1
        info["blocking"] = info["blocking"] or blocking
        n += 1
        if h["pid"]:
            hit_pid[(h["ep"], h["pid"])].append(h)
        if h["norm"]:
            hit_norm[(h["ep"], h["norm"])].append(h)
        hit_server[h["ep"]].append(h)
    d.hit_server = hit_server
    log(f"  {n:,} hits")

    # runtime techniques, two indexes: process id and normalised command
    path = dataset / "runtime_techniques.csv"
    if not path.exists():
        sys.exit(f"{path} is missing: this dataset was written without runtime techniques. "
                 f"Run analyze.py for this window again (pulls already in the folder are reused; only the technique pull is new).")
    tech_pid, tech_norm = defaultdict(Counter), defaultdict(Counter)
    tid_pid, tid_norm = defaultdict(Counter), defaultdict(Counter)       # VDL detections: the identity (TTP/1124-A) of the technique's extra data
    n = 0
    for r in A.read_csv(path):
        ep, pid, tt = r["endpoint_id"], pid_of(r.get("sophos_pid")), r["technique_type"]
        idents = []
        if tt in VDL_TECHNIQUES:
            idents = [x.strip() for x in (r.get("identity") or "").split(";") if x.strip()]
            if not idents:     # the *_detection events have no identities array: the detection is in the evidence text, "... (GENE/IRONPYTH-A - T1059.006)"
                idents = VDL_IN_EVIDENCE.findall(r.get("associated_evidence") or "")
        if pid:
            tech_pid[(ep, pid)][tt] += 1
            for x in idents:
                tid_pid[(ep, pid)][(tt, x)] += 1
        if r.get("process_command_line"):
            norm = C.normalise(r["process_command_line"])
            tech_norm[(ep, norm)][tt] += 1
            for x in idents:
                tid_norm[(ep, norm)][(tt, x)] += 1
        n += 1
    log(f"  {n:,} runtime technique events")

    # attacker commands: one instance per (server, normalised command), whatever the family
    inst = {}
    for r in d.activity:
        if r["family"] in NOT_COMMANDS or (r["command_line"] or "").startswith(DETECTED_PREFIX):
            continue
        key = (r["endpoint_id"], C.normalise(r["command_line"]))
        i = inst.get(key)
        if i is None:
            i = inst[key] = {"ep": r["endpoint_id"], "norm": key[1], "cmd": r["command_line"], "families": set()}
        i["families"].add(r["family"])
    d.inst = list(inst.values())

    for i in d.inst:
        ep, norm = i["ep"], i["norm"]
        seen = {}
        techs, tids = Counter(), Counter()
        for pid in pids.get((ep, norm), ()):
            for h in hit_pid.get((ep, pid), ()):
                seen[id(h)] = h
            techs += tech_pid.get((ep, pid), Counter())
            tids += tid_pid.get((ep, pid), Counter())
        for h in hit_norm.get((ep, norm), ()):
            seen[id(h)] = h
        techs += tech_norm.get((ep, norm), Counter())
        tids += tid_norm.get((ep, norm), Counter())
        i["all_rules"] = Counter(h["rule"] for h in seen.values())
        i["techs"], i["tech_ids"] = techs, tids
    return d


# --------------------------------------------------------------------------------------------------
# Subtypes
# --------------------------------------------------------------------------------------------------
def keys_of(family, command_line):
    """The subtypes a command of this activity belongs to. Sorted as command_report sorts it: (activity, None) for an activity that is one row,
    (activity, MITRE technique) for one split by kind, (activity, row number) for one split by method. Secret theft, credential dumping and account
    creation are split by what the command shows (SPLITS), and a command can show several."""
    text = command_line or ""
    if family in SPLITS:
        seen = C.decode_payloads(text)
        ids = [i for i, _, rx, _, _ in SPLITS[family] if rx and rx.search(seen)]
        if "boot_key" in ids and ("sam" in ids or "security" in ids):
            ids.remove("boot_key")          # the SYSTEM hive is the other half of a SAM or SECURITY save, not a theft of its own
        return [(family, i) for i in ids or ["other"]]
    if family in CR.SPLIT_BY_KIND:
        return [(family, CR.main_technique(family, text.lower()) or "other")]
    if family in CR.SPLIT_BY_TOOL:
        rows, seen = CR.SPLIT_BY_TOOL[family], CR.readable(text)
        return [(family, next((i for i, row in enumerate(rows) if any(re.search(rx, seen, re.I) for _, rx in row[1])), len(rows) - 1))]
    return [(family, None)]


# Subtype names that differ from the MITRE technique's own name. The same technique is two different rows under persistence and lateral
# movement, and the lateral one is always run against another machine.
KIND_NAMES = {("lateral_movement", "T1053.005"): "Remote Scheduled Task"}


def subtype_info(key):
    """(Subtype name, what it is, what it gives the attacker, what to do about it) for a key of keys_of."""
    f, sub = key
    note, gains, todo = WHAT.get(f) or C.FAMILY_NOTES[f].replace("http://...", "a URL"), CAPABILITIES[f], GD.GUIDANCE.get(f, "")
    if sub is None:
        return CR.activity_name(f), note, gains, todo
    if f in SPLITS:
        _, name, _, what, own = next(r for r in SPLITS[f] if r[0] == sub)
        return f"{CR.activity_name(f)}: {name}", what, own or gains, GD.SUBTYPE_GUIDANCE.get((f, sub), todo)
    if f in CR.SPLIT_BY_KIND:
        name = KIND_NAMES.get((f, sub)) or ("Other" if sub == "other" else TECHNIQUES.get(sub, sub).split(": ", 1)[-1])
        return name, WHAT_SUBTYPE.get((f, sub)) or CR.KIND_NOTES.get((f, sub), note), SUBTYPE_CAPABILITIES.get((f, sub), gains), GD.SUBTYPE_GUIDANCE.get((f, sub), todo)
    name, _, row_note, _, _ = CR.SPLIT_BY_TOOL[f][sub]
    return name, WHAT_SUBTYPE.get((f, name)) or row_note or note, SUBTYPE_CAPABILITIES.get((f, name), gains), GD.SUBTYPE_GUIDANCE.get((f, name), todo)


def subtype_keys(f):
    """Every subtype an activity can have, in command_report's order."""
    if f in SPLITS:
        return [(f, r[0]) for r in SPLITS[f]]
    if f in CR.SPLIT_BY_KIND:
        return [(f, t) for t in dict.fromkeys(t for _, t, _ in CR.MITRE.get(f, []))]
    if f in CR.SPLIT_BY_TOOL:
        return [(f, i) for i in range(len(CR.SPLIT_BY_TOOL[f]))]
    return [(f, None)]


# The types: the parts of an attack command_report splits its tables by, with the line it gives for each.
TYPES = [(CR.title_case(CR.PROBING[0]), CR.PROBING[1], None)] + [(CR.title_case(t), about, fams) for t, about, fams in CR.ATTACK_STAGES]


def type_of(f):
    """The type of an activity: the attack stage that lists it, else Probing and Recon."""
    return next((t for t, _, fams in TYPES if fams and f in fams), TYPES[0][0])


def tier_of(f):
    return C.TIER.get(f) or TIER_OF.get(f) or 3


def plural(n, word):
    return f"{n:,} {word if n == 1 else word + 's'}"


def rule_kind(info):
    """Protection rule (sophos_detections_windows) or RuntimeIOC (everything else), and what it does."""
    if info["queries"].get("sophos_detections_windows", 0) > 0:
        return "Protection rule", "blocks" if info["blocking"] else "detect-only"
    return "RuntimeIOC", ""


def collect(d):
    """Per subtype: servers, customers, commands, and the rules and techniques that fired on it."""
    fam = defaultdict(lambda: {"servers": set(), "cust": set(), "cmds": set(), "rows": 0, "detections": Counter(), "first": None, "last": None,
                               "inst": 0, "rules": Counter(), "techs": Counter(), "tech_inst": 0, "vdl": defaultdict(Counter)})
    # prevalence from every activity row, command or detection
    for r in d.activity:
        f = r["family"]
        if f in SKIP:
            continue
        text = r["command_line"] or ""
        for key in keys_of(f, text):
            g = fam[key]
            g["servers"].add(r["endpoint_id"])
            g["cust"].add(r["customer_id"])
            g["rows"] += 1
            if text.startswith(DETECTED_PREFIX):
                g["detections"][text[len(DETECTED_PREFIX):].split(" in ")[0].split(" (")[0].strip()] += 1
            else:
                g["cmds"].add(canon(text))
            t = r["time_utc"]
            g["first"] = t if g["first"] is None else min(g["first"], t)
            g["last"] = t if g["last"] is None else max(g["last"], t)
    # what fired, from the commands matched to hits and techniques
    for i in d.inst:
        for f in i["families"]:
            if f in SKIP:
                continue
            for key in keys_of(f, i["cmd"]):
                g = fam[key]
                g["inst"] += 1
                g["rules"].update(i["all_rules"].keys())
                if i["techs"]:
                    g["tech_inst"] += 1
                    g["techs"].update(i["techs"].keys())
                for (tech, ident), _ in i["tech_ids"].items():
                    g["vdl"][tech][ident] += 1          # commands, not events, that had this VDL detection
    # detection rows (AmsiGuard, a malware name) are not commands: they are covered by the hits of that detection name on the server
    for r in d.activity:
        text = r["command_line"] or ""
        if r["family"] in SKIP or not text.startswith(DETECTED_PREFIX):
            continue
        name = text[len(DETECTED_PREFIX):].split(" in ")[0].split(" (")[0].strip().split(":")[0]
        found = {h["rule"] for h in d.hit_server.get(r["endpoint_id"], ()) if name and (h["name"].startswith(name) or name in h["rule"])}
        for key in keys_of(r["family"], text):
            fam[key]["inst"] += 1
            fam[key]["rules"].update(found)
    return fam


def hunting_guide(g, d, total_inst, key):
    """Protection rules, RuntimeIOCs and RuntimeTechniques seen firing on this subtype, most specific first."""
    prot, ioc = [], []
    n = max(g["inst"], 1)
    for rule, c in g["rules"].most_common():
        info = d.rule_info.get(rule)
        if not info:
            continue
        share = c / n
        if c < 2 and n >= 10 or share < MIN_SHARE:
            continue
        overall = d.rule_total.get(rule, 0) / max(total_inst, 1)
        kind, mode = rule_kind(info)
        sev = max(info["sev"]) if info["sev"] else 0
        tag = f"{rule} ({mode}, " if kind == "Protection rule" else f"{rule} (sev {sev}, "
        tag += f"{share * 100:.0f}% of these)"
        if overall >= GENERIC:
            tag = tag[:-1] + f"; generic: fires on {overall * 100:.0f}% of all attacker commands)"
        (prot if kind == "Protection rule" else ioc).append((tag, share, overall))
    # specific rules first: high share of this subtype, low share of everything
    specific_first = lambda t: (t[2] >= GENERIC, -t[1])
    prot.sort(key=specific_first)
    ioc.sort(key=specific_first)
    techs = []
    for t, c in g["techs"].most_common(8):
        head = f"{t} ({c / max(g['tech_inst'], 1) * 100:.0f}%)"
        vdl = ""
        if g["vdl"].get(t):      # VDL based technique: list the VDL detections (identity) under it
            ids = g["vdl"][t].most_common()
            vdl = "VDL " + ", ".join(f"{k} x{v}" for k, v in ids[:SHOWN]) + (f" and {len(ids) - SHOWN} more" if len(ids) > SHOWN else "")
        elif t in VDL_TECHNIQUES:     # the scan ran and found nothing: there is no VDL detection to name
            vdl = "no VDL detection (clean scan)"
        overall = d.tech_total.get(t, 0) / max(total_inst, 1)
        techs.append({"name": t, "head": head, "vdl": vdl, **technique_hunt(t, key, overall)})
    return [x[0] for x in prot], [x[0] for x in ioc], techs


COMMAND_COLUMNS = ("process_command_line", "target_process_command_line")


def technique_hunt(t, key, overall):
    """What a technique records and, when it is generic, how to hunt with it: the description, why it is generic, the fields to read,
    the filters that narrow it, and a search of runtime_activity_iceberg for this subtype. Generic is the rules' own judgement
    (technique_notes.py) or a technique that fired on a fifth or more of all attacker commands."""
    info = TN.INFO.get(t)
    out = {"desc": info["desc"] if info else "", "generic": False, "why": "", "fields": [], "narrow": [], "sql": ""}
    spread = overall >= GENERIC
    if not (info and info["generic"]) and not spread:
        return out
    out["generic"] = True
    out["why"] = ((info["why"] if info and info["generic"] else "") or (f"fired on {overall * 100:.0f}% of all attacker commands, so it flags the exploit chain rather than this subtype" if spread else "")).rstrip(". ")
    if info:
        out["fields"], out["narrow"] = info["fields"][:4], info["narrow"][:3]
    match = info["match"] if info else None
    terms = HT.terms_for(key[0], CR.SPLIT_BY_TOOL[key[0]][key[1]][0] if key[0] in CR.SPLIT_BY_TOOL else key[1])
    # the subtype's command text can only be matched on a column that holds a command
    commandish = match in COMMAND_COLUMNS or (match == "technique_value" and any("command" in f for f in info["fields"]))
    sql = f"technique_type = '{t}'"
    if terms and commandish and t not in VDL_TECHNIQUES:
        sql += f" AND regexp_like(lower({match}), '{terms}')"
    out["sql"] = sql
    return out


def tech_plain(x):
    """One technique as a line of text, for the CSV."""
    s = x["head"] + (f": {x['desc']}" if x["desc"] else "") + (f" [{x['vdl']}]" if x["vdl"] else "")
    if x["generic"]:
        s += f" [GENERIC: {x['why']}; search: {x['sql']}" + (f"; fields: {'; '.join(x['fields'])}" if x["fields"] else "") + (f"; narrow: {'; '.join(x['narrow'])}" if x["narrow"] else "") + "]"
    return s


def tech_md(x):
    """One technique as a list item of a Markdown table cell."""
    s = f"- `{x['name']}`{x['head'][len(x['name']):]}" + (f": {x['desc']}" if x["desc"] else "") + (f" **{x['vdl']}**" if x["vdl"] else "")
    if x["generic"]:
        s += f"<br>*Generic: {x['why']}.* Search `runtime_activity_iceberg`: `{x['sql']}`"
        if x["fields"]:
            s += "<br>Fields: " + "; ".join(f"`{f}`" if " = " not in f else f"`{f.split(' = ', 1)[0]}` = {f.split(' = ', 1)[1]}" for f in x["fields"])
        if x["narrow"]:
            s += "<br>Narrow with: " + "; ".join(f"`{n}`" if "=" in n else n for n in x["narrow"])
    return s


def tech_html(x):
    e = html.escape
    s = f"<li><code>{e(x['name'])}</code>{e(x['head'][len(x['name']):])}" + (f": {e(x['desc'])}" if x["desc"] else "") + (f" <b>{e(x['vdl'])}</b>" if x["vdl"] else "")
    if x["generic"]:
        s += f"<br><i>Generic: {e(x['why'])}.</i> Search <code>runtime_activity_iceberg</code>: <code>{e(x['sql'])}</code>"
        if x["fields"]:
            s += "<br>Fields:<ul>" + "".join(f"<li>{e(f)}</li>" for f in x["fields"]) + "</ul>"
        if x["narrow"]:
            s += "<br>Narrow with:<ul>" + "".join(f"<li>{e(n)}</li>" for n in x["narrow"]) + "</ul>"
    return s + "</li>"


def build(d):
    fam = collect(d)
    total_inst = len(d.inst)
    d.rule_total = Counter()
    d.tech_total = Counter()
    for i in d.inst:
        d.rule_total.update(i["all_rules"].keys())
        d.tech_total.update(i["techs"].keys())
    n_srv = len(d.hosts)
    rows = []
    order = [f for f in C.FAMILY_NOTES if f not in SKIP]
    keys = {k for f in order for k in subtype_keys(f)} | {k for k in fam if k[0] in order}      # a kind with no rule of its own ("other") appears when seen
    type_rank = {t: i for i, (t, _, _) in enumerate(TYPES)}
    keys = sorted(keys, key=lambda k: (type_rank[type_of(k[0])], -len(fam[k]["servers"]), tier_of(k[0]), CR.harm_rank(k[0]), str(k[1])))
    for key in keys:
        f = key[0]
        g = fam[key]
        prot, ioc, techs = hunting_guide(g, d, total_inst, key)
        name, what, gains, todo = subtype_info(key)
        if not todo.strip():
            raise SystemExit(f"No guidance for {name} {key}: add it to guidance.py (GUIDANCE for an activity, SUBTYPE_GUIDANCE for a kind, method or split).")
        sub = CR.SPLIT_BY_TOOL[f][key[1]][0] if f in CR.SPLIT_BY_TOOL else key[1]       # a method is found by its name, a kind by its MITRE technique
        lake, journals = HT.tips_for(f, sub)
        sql = HT.sql_for(f, sub)
        rows.append({
            "family": f, "category": category_of(key), "type": type_of(f), "subtype": name, "tier": tier_of(f), "what": what, "gains": gains, "guidance": todo,
            "servers": len(g["servers"]), "server_ids": g["servers"], "customer_ids": g["cust"], "customers": len(g["cust"]), "cmds": len(g["cmds"]), "activity_rows": g["rows"],
            "pct": f"{len(g['servers']) / n_srv * 100:.0f}%" if n_srv else "",
            "detections": ", ".join(f"{k} x{v}" for k, v in g["detections"].most_common(3)),
            "first": g["first"] or "", "last": g["last"] or "",
            "lake": lake, "sql": sql, "journals": journals, "prot": prot, "ioc": ioc, "techs": techs,
            "more_p": max(len(prot) - SHOWN, 0), "more_i": max(len(ioc) - SHOWN, 0),
        })
    d.unseen = [f"{r['type']}: {r['subtype']}" for r in rows if not r["servers"]]      # left out of the report: nothing of them in the window
    return [r for r in rows if r["servers"]]


# --------------------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------------------
def prevalence(r):
    s = f"**{plural(r['servers'], 'server')}** ({r['pct']} of exploited servers)<br>**{plural(r['customers'], 'customer')}**<br>"
    s += f"{plural(r['cmds'], 'distinct command')}" if r["cmds"] else "no command lines (detection only)"
    if r["detections"]:
        s += f"<br>detections: {r['detections']}"
    return s


def guide_cell(r):
    def part(title, items, more, none):
        if not items:
            return f"**{title}:** {none}"
        return f"**{title}:**<br>" + "<br>".join(f"- `{x}`" for x in items) + (f"<br>- and {more} more (in the CSV)" if more else "")
    nothing = "none fired on it in this window"
    techs = "**RuntimeTechniques:**<br>" + "<br>".join(tech_md(x) for x in r["techs"][:SHOWN]) if r["techs"] else f"**RuntimeTechniques:** {nothing}"
    return "<br><br>".join([part("Protection rules", r["prot"][:SHOWN], r["more_p"], nothing),
                            part("RuntimeIOCs", r["ioc"][:SHOWN], r["more_i"], nothing),
                            techs,
                            part("Sophos Data Lake", r["lake"], 0, "nothing listed") + (("<br>" + sql_md(r["sql"])) if r["sql"] else ""),
                            part("Windows event journals", r["journals"], 0, "nothing listed")])


def sql_md(queries):
    """The SQL queries of a subtype as a section of a table cell: <pre> keeps the layout, line breaks are entities so the row stays on one line."""
    if not queries:
        return ""
    body = "<br>".join(f"<b>{html.escape(title)}</b><pre>{html.escape(sql).replace(chr(10), '&#10;')}</pre>" for title, sql in queries)
    return f"<b>SQL queries ({len(queries)})</b><br>{body}"


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(rows, label, manifest, d, csv_name="impact_machines.csv"):
    n_srv, n_cust = len(d.hosts), len({h["customer_id"] for h in d.hosts.values()})
    L = [f"# NemesOracle impact assessment: {label}", "",
         f"Window {manifest.get('window_start_utc', '?')} to {manifest.get('window_end_utc', '?')} UTC. What each type of command attackers ran under `oracle.exe` "
         f"after the exploit (CVE-2026-127507) gives them, how common it is, and how to find it. {plural(n_srv, 'exploited server')} in {plural(n_cust, 'customer')}.", "",
         "Rows are the *What attackers did* rows of the analyzer's `command_report.py`. The **Type** is the part of an attack, the **Subtype** the row in it: an activity of the "
         "classifier (`classifier.py`), or for persistence, lateral movement and defense evasion the kind of it, for privilege escalation the method, and for secret theft, credential dumping "
         "and account creation what was taken or made. The types, in the order of an attack:", ""]
    L += [f"- **{t}:** {about}" for t, about, _ in TYPES]
    L += [""] + GI.machines_intro(csv_name, "every machine affected in this window")
    if d.unseen:
        L += ["", f"Only subtypes seen in the window are listed. Not seen, so left out ({len(d.unseen)}): " + "; ".join(d.unseen) + "."]
    L += ["", "Tier 1 is payload or impact, Tier 2 foothold, privilege escalation or evasion, Tier 3 probe or recon. Within a type, the most widespread subtype comes first.", "",
          "**Hunting Guide** lists what *was seen firing* on that subtype in the window, with the share of its commands each rule covered. "
          "A rule marked *generic* fires on a fifth or more of all attacker commands (it flags the exploit chain, not the subtype), so it is weak evidence of it on its own. "
          "RuntimeTechniques are telemetry, not alerts: they show where a hunt can look even when no rule fires. Each has a short description of what has to happen for it to fire, "
          "read from the rules (`technique_notes.py`). A *generic* technique (the rules record it for ordinary activity, or it fired on a fifth or more of all attacker commands) says little on its own, "
          "so it also gives the search to run in `runtime_activity_iceberg`, the fields to read and the filters that narrow it: the search matches this subtype's command text "
          "(`TERMS` in `hunting_tips.py`, a starting point rather than a full list) on the column that holds the command. For a technique raised on a process start, `process_*` is the new process and `parent_process_name` the launcher, "
          "so `oracle.exe` is the parent. Some techniques only record in Monitor or Aggressive mode, or are sampled, so finding nothing is weak evidence. The VDL based ones (`amsi_scan`, `amsi_scan_detection`, `file_scan`, `file_scan_detection`) "
          "list the VDL detections (the identity in the technique's extra data) under them, with the number of commands each covered. "
          "**Sophos Data Lake** and **Windows event journals** are not from this window's data: they are what to search for by hand, written for each subtype (`hunting_tips.py`). "
          "Under the Data Lake searches, a **SQL queries** section has queries to run in the Data Lake (fill in the `<FromDate>`, `<ToDate>`, `<FromDateISO>` and `<ToDateISO>` placeholders as for the queries in `sql/`): "
          "the commands of that kind run by `oracle.exe` or the processes it started, the detections on those servers whose command matches, and for scheduled tasks, services, logons and downloads the table of their own. "
          "They are limited to servers where `oracle.exe` started a process, and match the subtype's command text with the patterns in `TERMS` (`hunting_tips.py`). "
          "Event IDs depend on auditing being on (Security 4688 needs command-line auditing, PowerShell 4104 needs script block logging, 4663 and 4657 need an audit rule on the object, Sysmon IDs need Sysmon), "
          "so a journal that is off is a gap in what can be found, not proof that nothing happened. Every search starts from `oracle.exe` and its descendants, and from the endpoint's hits in `mdr_ioc_base_data`.", ""]
    head = ["Type", "Subtype", "Tier", "What is it", "Downstream capabilities gained", "Guidance", "Prevalence", "Hunting Guide"]
    for cat in (FURTHER, TRANSIENT):
        mine = [r for r in rows if r["category"] == cat]
        L += ["", f"## {cat}", "", CATEGORY_NOTES[cat], "",
              f"{plural(len(mine), 'subtype')} seen, on {plural(len({s for r in mine for s in r['server_ids']}), 'server')} "
              f"({len({s for r in mine for s in r['server_ids']}) / max(n_srv, 1) * 100:.0f}% of exploited servers).", ""]
        if mine:
            L += ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
            for r in mine:
                L.append("| " + " | ".join(cell(x) for x in [f"**{r['type']}**", f"**{r['subtype']}**", r["tier"], r["what"], r["gains"], r["guidance"], prevalence(r), guide_cell(r)]) + " |")
        else:
            L += ["Nothing in this category was seen in the window."]
    L += ["", "## How to read this", "",
          "- **Requiring further action** and **Transient activities** are two tables of the same form. Which one a subtype is in is set in `impact_assessment.py` (`TRANSIENT_FAMILIES`, `TRANSIENT_SUBTYPES`): "
          "the question is whether anything is left to deal with after the vulnerability is patched and the Oracle database server restarted.",
          "- **Secret Theft**, **Credential Dumping** and **Account Creation** are split by what the command shows (`SPLITS`): the kind of secret, the kind of credential store, the kind of account. "
          "A command that shows several (one findstr for a machineKey and a password) counts under each, so the rows of one activity can add up to more than its servers; the commands none of the patterns name are under *Other*.",
          "- **Prevalence** counts servers and customers with at least one command of that subtype in the window, from the dataset's activity rows. Distinct commands are normalised (numbers, GUIDs and hex runs collapsed).",
          "- **Protection rule** is a hit from `sophos_detections_windows`: *blocks* when it ran in blocking mode (`monitor_mode` 0) on any server, otherwise *detect-only*. **RuntimeIOC** is any other hit, shown with its highest severity (6+ opens a case, 5 appends to one).",
          "- A rule is matched to a command when it is on the same server and has the process id of a run of that command, or the same normalised command line. Detection-based activities (`in_memory_code`, `ransomware`, malware names) match the hits of that detection name on the server.",
          "- A command that does several things (a kit stage that downloads, runs and hides its output) counts for every activity it shows, so a rule can appear under a subtype it did not target. "
          "Rules that cover a high share of one subtype and little else are the best hunting leads.",
          f"- The lists show only rules that covered {MIN_SHARE * 100:.0f}% or more of the subtype's commands; the report shows the first eight of each list and the CSV has them all. A rule that exists but did not fire in this window does not appear.",
          "- **What is it** is the classifier's own description of the activity (`FAMILY_NOTES`), or `command_report`'s description of the kind or method. **Downstream capabilities** are written by hand "
          "(`CAPABILITIES` for an activity, `SUBTYPE_CAPABILITIES` for a kind or method, in `impact_assessment.py`) and are the usual consequence, not something observed on these servers. **Guidance** is what to do about the subtype after patching and restarting (`guidance.py`): what to remove, what to rotate or reset, and where else to look.", ""]
    return "\n".join(L)


def html_sql(queries):
    if not queries:
        return ""
    body = "".join(f"<p><b>{html.escape(title)}</b></p><pre>{html.escape(sql)}</pre>" for title, sql in queries)
    return f"<details><summary>SQL queries ({len(queries)})</summary>{body}</details>"


def html_page(rows, label, csv_name="impact_machines.csv"):
    def li(items, none="none fired on it in this window"):
        return "".join(f"<li><code>{html.escape(x)}</code></li>" for x in items) or f"<li class=n>{none}</li>"
    body = []
    for r in rows:
        prev = (f"<b>{plural(r['servers'], 'server')}</b> ({r['pct']})<br><b>{plural(r['customers'], 'customer')}</b><br>"
                + (plural(r["cmds"], "distinct command") if r["cmds"] else "detection only"))
        body.append(f"<tr class=t{r['tier']} data-cat=\"{html.escape(r['category'], quote=True)}\" data-type=\"{html.escape(r['type'], quote=True)}\" data-sub=\"{html.escape(r['subtype'], quote=True)}\" data-tier=\"{r['tier']}\">"
                    f"<td>{html.escape(r['category'])}</td><td><b>{html.escape(r['type'])}</b></td><td><b>{html.escape(r['subtype'])}</b></td><td>{r['tier']}</td>"
                    f"<td>{html.escape(r['what'])}</td><td>{html.escape(r['gains'])}</td><td>{html.escape(r['guidance'])}</td><td>{prev}</td>"
                    f"<td><b>Protection rules</b><ul>{li(r['prot'][:SHOWN])}</ul><b>RuntimeIOCs</b><ul>{li(r['ioc'][:SHOWN])}</ul><b>RuntimeTechniques</b><ul>{''.join(tech_html(x) for x in r['techs'][:SHOWN]) or '<li class=n>none fired on it in this window</li>'}</ul>"
                    f"<b>Sophos Data Lake</b><ul>{li(r['lake'], 'nothing listed')}</ul>{html_sql(r['sql'])}<b>Windows event journals</b><ul>{li(r['journals'], 'nothing listed')}</ul></td></tr>")
    types = list(dict.fromkeys(r["type"] for r in rows))
    tiers = sorted({r["tier"] for r in rows})
    opts = lambda items, all_label: f"<option value=''>{all_label}</option>" + "".join(f"<option>{html.escape(str(x))}</option>" for x in items)
    sub_by_type = {t: list(dict.fromkeys(r["subtype"] for r in rows if r["type"] == t)) for t in types}
    cats = [c for c in (FURTHER, TRANSIENT) if any(r["category"] == c for r in rows)]
    bar = ("<div id=bar><label>Category <select id=fg>" + opts(cats, "All categories") + "</select></label>"
           "<label>Type <select id=ft>" + opts(types, "All types") + "</select></label>"
           "<label>Subtype <select id=fs>" + opts(dict.fromkeys(r["subtype"] for r in rows), "All subtypes") + "</select></label>"
           "<label>Tier <select id=fi>" + opts(tiers, "All tiers") + "</select></label>"
           "<label>Search <input id=fq type=search placeholder='words in any column' size=34></label>"
           "<button id=fc type=button>Clear</button><span id=cnt></span></div>")
    return ("<!doctype html><meta charset=utf-8><title>NemesOracle impact assessment " + html.escape(label) + "</title><style>"
            "body{font:14px/1.45 system-ui,sans-serif;margin:20px;color:#222}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:8px;vertical-align:top}"
            "th{background:#f0f0f0;position:sticky;top:0}ul{margin:4px 0 8px;padding-left:18px}code{font-size:12px;word-break:break-all}.n{color:#888;list-style:none;margin-left:-18px}"
            ".t1 td:nth-child(4){background:#fde2e2}.t2 td:nth-child(4){background:#fff1d6}.t3 td:nth-child(4){background:#e6f0ff}td:nth-child(4){text-align:center;font-weight:bold}"
            "#bar{display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;margin:0 0 12px;padding:8px 10px;background:#f6f6f6;border:1px solid #ddd}"
            "#bar label{display:flex;gap:6px;align-items:center}#bar select,#bar input{font:inherit;padding:2px 4px}#cnt{color:#555;margin-left:auto}tr.hide{display:none}"
            "</style><h1>NemesOracle impact assessment: " + html.escape(label) + "</h1><p>Affected machines: <a href=\"" + html.escape(csv_name, quote=True) + "\">" + html.escape(csv_name) + "</a> (customerId, machineId, tier, category, type, subtype). "
            "Find a customer there, then look up its type and subtype below for what to do about it.</p>" + bar
            + "<table><thead><tr><th>Category<th>Type<th>Subtype<th>Tier<th>What is it<th>Downstream capabilities gained<th>Guidance<th>Prevalence<th>Hunting Guide</tr></thead><tbody>"
            + "".join(body) + "</tbody></table><script>const SUBS=" + json.dumps(sub_by_type).replace("</", "<\\/") + ";" + FILTER_JS + "</script>")


# The filter bar of the HTML page: Category, Type, Subtype and Tier lists, and a search over every column (all the words must appear, any case).
# The Subtype list follows the Type chosen.
FILTER_JS = """
(()=>{
const $=id=>document.getElementById(id), rows=[...document.querySelectorAll('tbody tr')];
const fg=$('fg'), ft=$('ft'), fs=$('fs'), fi=$('fi'), fq=$('fq'), allSubs=[...fs.options].slice(1).map(o=>o.value);
const text=new Map(rows.map(r=>[r,r.textContent.toLowerCase()]));
function subs(){
  const keep=fs.value, list=ft.value?SUBS[ft.value]:allSubs;
  fs.innerHTML='';
  fs.add(new Option('All subtypes',''));
  list.forEach(s=>fs.add(new Option(s,s)));
  fs.value=list.includes(keep)?keep:'';
}
function apply(){
  const words=fq.value.toLowerCase().split(/\\s+/).filter(Boolean);
  let n=0;
  rows.forEach(r=>{
    const ok=(!fg.value||r.dataset.cat===fg.value)&&(!ft.value||r.dataset.type===ft.value)&&(!fs.value||r.dataset.sub===fs.value)&&(!fi.value||r.dataset.tier===fi.value)
             &&words.every(w=>text.get(r).includes(w));
    r.classList.toggle('hide',!ok);
    if(ok)n++;
  });
  $('cnt').textContent='Showing '+n+' of '+rows.length+' rows';
}
ft.onchange=()=>{subs();apply();};
fg.onchange=fs.onchange=fi.onchange=apply;
fq.oninput=apply;
$('fc').onclick=()=>{fg.value=ft.value=fs.value=fi.value=fq.value='';subs();apply();};
apply();
})();
"""


def write_csv(path, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["category", "type", "subtype", "tier", "what_is_it", "downstream_capabilities", "guidance", "servers", "customers", "pct_of_exploited_servers", "distinct_commands",
                    "activity_rows", "detections", "first_seen_utc", "last_seen_utc", "protection_rules", "runtime_iocs", "runtime_techniques", "data_lake_searches", "data_lake_sql", "windows_event_journals"])
        for r in rows:
            w.writerow([r["category"], r["type"], r["subtype"], r["tier"], r["what"], r["gains"], r["guidance"], r["servers"], r["customers"], r["pct"], r["cmds"], r["activity_rows"], r["detections"], r["first"], r["last"],
                        "; ".join(r["prot"]), "; ".join(r["ioc"]), "; ".join(tech_plain(x) for x in r["techs"]), " | ".join(r["lake"]), "\n\n".join(f"-- {t}\n{q}" for t, q in r["sql"]), " | ".join(r["journals"])])


def machine_pairs(rows, d):
    """{(type, subtype): {(customer id, machine id)}} from the machines each subtype was seen on."""
    return {(r["type"], r["subtype"]): {(d.hosts[s]["customer_id"], s) for s in r["server_ids"] if s in d.hosts} for r in rows}


def write_machines_csv(path, rows, pairs):
    GI.write_machines(path, [(c, m, r["tier"], r["category"], r["type"], r["subtype"]) for r in sorted(rows, key=lambda r: (r["tier"], r["type"], r["subtype"]))
                             for c, m in sorted(pairs[(r["type"], r["subtype"])])])


def main():
    if len(sys.argv) != 2 or sys.argv[1] in ("-h", "--help"):
        sys.exit(__doc__)
    run = Path(sys.argv[1]).resolve()
    dataset, out = run / "dataset", run / "reports"
    if not (dataset / "hosts.csv").exists():
        sys.exit(f"No dataset in {dataset}: run analyze.py for this window first.")
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    pre = A.report_prefix(run)
    log(f"Reading the dataset in {dataset}")
    d = load(dataset)
    log(f"  {len(d.hosts):,} servers, {len(d.inst):,} commands on servers")
    log("Working out the impact table")
    rows = build(d)
    out.mkdir(parents=True, exist_ok=True)
    md = out / f"{pre}impact_assessment.md"
    md.write_text(defang(report(rows, run.name, manifest, d, f"{pre}impact_machines.csv")) + "\n", encoding="utf-8")
    (out / f"{pre}impact_assessment.html").write_text(defang(html_page(rows, run.name, f"{pre}impact_machines.csv")), encoding="utf-8")
    write_csv(out / f"{pre}impact_assessment.csv", rows)
    pairs = machine_pairs(rows, d)
    write_machines_csv(out / f"{pre}impact_machines.csv", rows, pairs)
    doc = GI.update(run.parent, run.name, manifest, d.hosts.keys(), rows, [(t, about) for t, about, _ in TYPES], [FURTHER, TRANSIENT], CATEGORY_NOTES, finish=defang, pairs=pairs)
    log(f"Done: {md}")
    log(f"Global impact analysis updated: {doc}")
    log("  " + ", ".join(f"{r['type']}: {r['subtype']} {r['servers']}" for r in rows)[:300])


if __name__ == "__main__":
    main()
