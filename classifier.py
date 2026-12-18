"""
Sort the command lines run under IIS into attacker activities, and give each server a tier.

Each activity (a "family") belongs to one tier. A server's tier is the tier of its most serious activity:

  Tier 1  Payload or impact     the attacker ran a payload, planted a web shell, went after secrets or passwords,
                                or went past the server: ingress tool transfer plus running the payload, web shell
                                placement, code blocked inside the IIS process, secret theft, cloud-metadata theft,
                                credential dumping, ransomware (staging, encryption caught by CryptoGuard, or a
                                ransomware program detected), exfiltration or data staging, cryptomining, lateral
                                movement, a command-and-control loop
  Tier 2  Foothold, privesc, or   persistence (scheduled tasks, services, accounts, tunnels), defense evasion, killing
          evasion               processes or stopping services, privilege-escalation tools, ingress tool transfer
                                with no run of the payload seen. Killing processes or stopping services is common in
                                a customer's own software, so it raises the tier of a server that has another
                                activity but never puts a server in the intrusion set by itself
  Tier 3  Probe or recon only   exploit probes, a burst of recon commands, internal discovery, or a rule hit
                                (Access_1b, Access_3b, Persist_26c block, case-creating dr_persist_22a) and nothing more

Patterns run on the lower-cased command line, with any -EncodedCommand payload or echoed base64 decoded and
appended, so the patterns also see what an encoded command does.
"""
import base64
import re

# A URL whose host is a public IPv4 address (also the "http:{0}{0}1.2.3.4" form built with -f [char]47).
PUBLIC_IP_URL = (r"https?(://|:\{0\}\{0\})"
                 r"(?!10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
# Hosting services attackers use for throw-away downloads.
BAD_HOSTS = (r"workers\.dev|webhook\.site|ngrok|trycloudflare|transfer\.sh|temp\.sh|pastebin|raw\.githubusercontent"
             r"|github\.com/[^ ]+/releases/download|oast\.|interact\.sh")
REMOTE = rf"({PUBLIC_IP_URL}|{BAD_HOSTS})"
# A URL on any public host whose path ends in a program or script, such as http://sendio.si/create.exe. Hosts on the
# customer's own network are left out, like PUBLIC_IP_URL does.
REMOTE_FILE = (r"https?://(?!(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|localhost\b))[^\s\"'/]+"
               r"(/[^\s\"']*)?/[^\s\"'/?]+\.(exe|dll|scr|msi|hta|ps1|bat|cmd|vbs|jar)\b")
# A public IPv4 address on its own, and the folders attackers stage files in (Temp, Public, ProgramData, PerfLogs, web root).
PUBLIC_IP = r"(?<![\d.])(?!10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])"
STAGING_DIR = (r"(c:\\windows\\temp\\|c:\\users\\public\\|c:\\programdata\\|c:\\perflogs\\|%temp%|%public%|%programdata%"
               r"|\\appdata\\local\\temp\\|\\inetpub\\wwwroot\\)")
# Something that fetches remote content. The quotes in c"e""r""t""u""t""i""l" are removed before matching.
DOWNLOADER = (r"(\biex\b|invoke-expression|\birm\b|\biwr\b|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile"
              r"|downloaddata|net\.webclient|certutil.{0,40}-urlcache|bitsadmin|start-bitstransfer|\bcurl(\.exe)?\s|\bwget\s"
              r"|mshta|msiexec)")

# name, tier, regex. A family with tier None is recorded as evidence but never puts a server in a tier by itself.
FAMILIES = [
    # ---- Tier 1: payload run or impact ----
    ("payload_run", 1,
     # download and run in one step: iex(irm ...), irm ... | iex, mshta/msiexec/regsvr32/rundll32 straight from a URL
     r"(\biex\b|invoke-expression).{0,200}(\birm\b|\biwr\b|invoke-restmethod|invoke-webrequest|downloadstring|downloaddata)"
     r"|(\birm\b|\biwr\b|invoke-restmethod|invoke-webrequest|downloadstring).{0,300}\|\s*(iex|invoke-expression)\b"
     r"|\bmshta(\.exe)?\"?\s+\"?https?:|\bmsiexec(\.exe)?\"?\s.{0,40}https?:|\bregsvr32\b.{0,80}/i:\"?https?:"
     r"|\brundll32\b.{0,80}(javascript:|https?:)"),
    ("dropped_binary", 1,
     # a shell starts a program kept straight in Public, Windows\Temp, PerfLogs or %TEMP% (or one folder below);
     # "for %i in ("c:\windows\temp\x.exe")" only reads the file, so a bracket after "in" does not count
     r"(/c\s+|&&?\s*|\bstart\s+(/b\s+)?(\"\"\s+)?(/b\s+)?|(?<!\bin\s)\(\s*|\bcall\s+)\"?"
     r"(c:\\users\\public\\|c:\\windows\\temp\\|c:\\perflogs\\|%public%\\|%temp%\\)([^\\\s\"&|>()]+\\)?[^\\\s\"&|>()]+\.(exe|scr)\b"),
    ("c2_beacon", 1,
     r"while\s*\(\s*1\s*\).{0,200}(downloadstring|iex)|servercertificatevalidationcallback.{0,200}webclient"),
    ("ransomware_staging", 1,
     r"vssadmin(\.exe)?\s+(delete\s+shadows|resize\s+shadowstorage)|wmic(\.exe)?\s+shadowcopy\s+delete"
     r"|win32_shadowcopy.{0,60}(delete|remove)|bcdedit.{0,60}(recoveryenabled\s+no|ignoreallfailures)"
     r"|wbadmin(\.exe)?\s+delete\s+(catalog|backup|systemstatebackup)|cipher(\.exe)?\s+/w:|how_to_decrypt|readme_to_decrypt"),
    ("exfiltration", 1,
     # archives and database dumps written into a staging folder or the web root, where the attacker collects them
     rf"(\b7z[ar]?(\.exe)?\"?\s+a\s+(-\S+\s+)*|\brar(\.exe)?\"?\s+a\s+(-\S+\s+)*|winrar(\.exe)?\"?\s+a\s+(-\S+\s+)*"
     rf"|compress-archive\s.{{0,300}}-destinationpath\s+|\btar(\.exe)?\s+-?c[zjv]*f\s+)\"?{STAGING_DIR}"
     rf"|(mysqldump|pg_dump|\bbcp(\.exe)?\s.{{0,200}}\sout\s|sqlcmd\s.{{0,200}}\s-o\s).{{0,300}}{STAGING_DIR}"
     # uploads to a remote host
     rf"|\brclone\b|megacmd|mega-put|invoke-(webrequest|restmethod).{{0,200}}-infile|\.uploadfile\("
     rf"|curl(\.exe)?\"?.{{0,200}}(--upload-file|\s-f\s+\"?[\w.-]+=@|--data-binary\s+@)(?=.*{REMOTE})"
     rf"|(ftp(\.exe)?\s+-s:|\bpscp(\.exe)?\s)(?=.*{PUBLIC_IP})"),
    ("cryptomining", 1,
     r"xmrig|stratum\+(tcp|ssl)|\bminerd\b|cpuminer|nicehash|supportxmr|nanopool|minexmr|c3pool|hashvault|moneroocean"
     r"|--donate-level|\bnbminer\b|\blolminer\b|phoenixminer|kryptex"),
    ("lateral_movement", 1,
     r"\bpsexec(64)?(\.exe)?\b|\bpaexec\b|wmic(\.exe)?\s.{0,20}/node:|invoke-command\s.{0,100}-computername|enter-pssession"
     r"|new-pssession\s.{0,60}-computername|\bwinrs(\.exe)?\s.{0,20}-r(emote)?:|invoke-wmimethod.{0,200}-computername"
     r"|\bsc(\.exe)?\s+\\\\\S+\s+(create|config|start)\b|schtasks(\.exe)?\s.{0,60}/s\s+\S|net1?(\.exe)?\s+use\s+\\\\\S+\\(c|admin)\$"
     r"|copy.{0,200}\\\\\S+\\(c|admin)\$|\bmstsc(\.exe)?\s.{0,20}/v|smbexec|wmiexec|impacket|crackmapexec"),
    ("webshell_placement", 1,
     r"(move|copy|ren)\s+\S+\.(aspx|ashx|asmx|asp)\s+\S+\.(aspx|ashx|asmx|asp)|echo\s.{0,200}<%|zz_probe\.txt"),
    ("secret_hunting", 1,
     r"findstr.{0,160}(machinekey|password|connectionstring|apikey|api_key|secret|aws_|openai|akia)|type\s+\"?\S*(web|machine)\.config"
     # Oracle wallet, tnsnames, listener password files — attacker hunting for Oracle credentials to pivot to other DBs
     r"|wallet\s+open|mkstore.{0,80}(-viewEntry|-list)|tnsnames\.ora|sqlnet\.ora|listener\.ora"
     r"|orapwd(\.exe)?\s|type\s+\S*password\.ora|dir\s+/s\s+/b\s+\S*\.ora$"
     r"|applicationhost\.config|splashtop.{0,60}credential|dir\s+/s\s+/b\s+\S*web\.config|get-childitem env:"
     # a for loop that prints the size (%~zf) of every config, settings or key file it finds
     r"|\([^)]*\.(config|env|json|ini|ya?ml|xml|key|pem|pfx)\b[^)]*\)\s*do\s+@?echo\s+%~zf"
     r"|set\s*\|\s*findstr|\\gcloud|-filter\s+\"?settings\.txt|\\\.aws\\credentials|tobase64string.{0,400}web\.config|gzipstream.{0,300}\.config"
     # saved Windows logins, passwords in the registry, app-pool passwords, PuTTY sessions and private key files
     r"|cmdkey(\.exe)?\"?\s+/list|reg(\.exe)?\"?\s+query\s.{0,120}/f\s+\"?pass|reg(\.exe)?\"?\s+query\s.{0,160}\\winlogon"
     r"|appcmd(\.exe)?\"?\s+list\s+(apppools?|vdirs?|apps?|sites?)\b.{0,160}/(text:\*|text:\S*pass)"
     r"|simontatham\\putty|[\\/:]\*\.(pem|ppk|pfx|key)\b|\bid_rsa\b"),
    ("cloud_credential_theft", 1,
     r"169\.254\.169\.254|metadata\.google\.internal|computemetadata|metadata/identity/oauth2"),
    ("credential_dumping", 1,
     r"(procdump|minidump|createdump|out-minidump|\bdump).{0,80}lsass|lsass.{0,80}(\.dmp|minidump)|comsvcs(\.dll)?.{0,40}minidump|sekurlsa|mimikatz|procdump.{0,80}-ma\s|reg(\.exe)?\s+save\s+hklm\\(sam|system|security)"
     r"|ntdsutil|ntds\.dit|nanodump|pypykatz|lazagne|sharpkatz|dumpert"),
    # ---- Tier 2: foothold, privesc, or evasion ----
    ("persistence", 2,
     r"(schtasks.{0,30}/create|\bsc(\.exe)?\s+create|register-scheduledtask|new-service).{0,300}(\\programdata\\|\\users\\public\\|\\temp\\|\\appdata\\|winsvc)"
     r"|currentversion\\run\s.{0,40}/v\s"),
    ("account_creation", 2,
     r"net1?(\.exe)?\s+user\s+\S+\s+\S*\s*/add|net1?(\.exe)?\s+localgroup\s+\"?(administrators|remote desktop users)\"?\s+\S+\s+/add"
     r"|new-localuser|add-localgroupmember"),
    ("tunnel", 2,
     r"\bngrok(\.exe)?\"?\s+(tcp|http|start|authtoken|config)|\bfrpc(\.exe)?\"?\s+(-c|--config)|frpc\.(ini|toml)"
     r"|\bchisel(\.exe)?\"?\s+(client|server)|cloudflared.{0,40}tunnel|plink(\.exe)?\s.{0,100}\s-r\s"
     r"|\bssh(\.exe)?\s.{0,100}\s-[rld]\s+\d|netsh\s+interface\s+portproxy\s+add|revsocks|ligolo|neo-regeorg|\bsuo5\b"),
    ("process_killing", 2,
     r"\btaskkill(\.exe)?\"?\s.{0,60}/(im|pid)\b|\bnet1?(\.exe)?\"?\s+stop\s+\S|\bsc(\.exe)?\"?\s+stop\s+\S"
     r"|\bstop-process\b|\bstop-service\b|wmic(\.exe)?\s+process\s.{0,120}\b(delete|call\s+terminate)\b"),
    ("defense_evasion", 2,
     r"add-mppreference|set-mppreference.{0,60}(disable|exclusion)|netsh\s+advfirewall.{0,60}(state off|add rule)|wevtutil\s+cl|clear-eventlog"),
    ("privilege_escalation_tool", 2, r"printspoofer|\b(god|juicy|sweet|bad|efs|rogue)potato\b|seimpersonate"),
    ("payload_download", 2,
     rf"{DOWNLOADER}.{{0,300}}({REMOTE}|{REMOTE_FILE})|({REMOTE}|{REMOTE_FILE}).{{0,300}}{DOWNLOADER}"
     # a file written out in base64 pieces with echo, into a staging folder or the web root
     rf"|echo\s+[a-z0-9+/]{{40,}}={{0,2}}\s*>>?\s*\"?{STAGING_DIR}"),
    # ---- Tier 3: probe or recon only ----
    ("internal_discovery", 3,
     r"for\s+/l\s.{0,80}ping|nltest\s.{0,10}/domain_trusts|net1?\s+group\s+\"?domain admins|\barp\s+-a\b.{0,120}ping|sqlcmd\s.{0,200}\s-p\s"
     # Oracle-specific: listing other DB instances / services to identify lateral move targets
     r"|lsnrctl(\.exe)?\s+(status|services)|tnsping(\.exe)?\s+\S"),
    ("script_from_staging", 2,
     # cscript or wscript running a script file from a staging folder — a common post-exploit technique
     rf"(cscript|wscript)(\.exe)?(\s+//\w+)?\s+\"?{STAGING_DIR}[^\s\"]+\.(vbs|js|hta|bat|cmd|ps1)\b"),
    ("exploit_probe", 3,
     r"echo rce:|set /a \d+-1|nemesiis|endnmss|echo hg[0-9a-f]{8}|echo nmt\d|/cwhoami>|%temp%\\o 2> %temp%\\e"
     r"|(whoami|ipconfig|systeminfo|netstat|hostname|tasklist|net user)[^&|]{0,30}>>?\s*\S*(\\temp\\|%temp%|\\public\\)"
     # cmd /c set — dumps the full environment variables; a quick check that oracle.exe RCE works (CVE-2026-127507 probes)
     r"|cmd(\.exe)?\"?\s+/[cC]\s+\"?set\s*\"?\s*$"
     # cmd /c echo %username% or echo %computername% — confirming execution identity post-exploit
     r"|cmd(\.exe)?\"?\s+/[cC]\s+\"?echo\s+%(username|computername|userdomain|os)%\"?\s*$"
     r"|schtasks(\.exe)?\s+/run\b"),
    # Plain recon is recorded, but one-off recon alone does not put a server in the set.
    ("recon", None,
     r"\bwhoami\b|\bsysteminfo\b|\bipconfig\b|\bnetstat\b|\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|accounts|session)\b"
     r"|\bnltest\b|\bquser\b|query user|\bqwinsta\b|\btasklist\b|route print|wmic computersystem|wmic service get"),
]
FAMILY_RES = [(name, re.compile(rx)) for name, _, rx in FAMILIES]

# Tier of every family, including those found by analyze.py rather than by a command-line pattern.
TIER = {name: tier for name, tier, _ in FAMILIES}
TIER.update({
    "dropped_binary": 1,        # a program from a staging folder, started by a shell: the payload ran
    "ransomware": 1,            # CryptoGuard caught encryption, or a ransomware program was detected (analyze.py)
    "in_memory_code": 1,        # AmsiGuard blocked code inside the Oracle database process (analyze.py)
    "recon_burst": 3,           # three or more different recon commands within ten minutes
    "rule_hit": 3,              # a blocking rule hit with nothing else seen
    "dr_persist_22a": None,     # a dr_persist_22a hit below case-creating severity: evidence only
    "ai_classified": None,      # classified by AI pre-screen; tier is set directly on the host
})
# How a detection that analyze.py adds as an activity starts its text in activity.csv. Such a row is not a command line.
DETECTED = "Sophos detected "
TIER_NAMES = {1: "Payload or impact", 2: "Foothold, privesc, or evasion", 3: "Probe or recon only"}


def activity_phrase(family):
    """A family's name inside a sentence: payload_run becomes payload run."""
    return (family.replace("_", " ").replace("c2 ", "command-and-control ")
            .replace("in memory code", "entry process in-memory execution").replace("dropped binary", "dropped binary run")
            .replace("secret hunting", "secret theft"))

# Command lines that match a family but are the customer's own software at work. Each was reviewed by hand and found
# on a server with no other sign of intrusion. A matching command line is ignored completely: it gives no family, does
# not count as a dropped binary, and a rule hit on it does not put the server in the intrusion set.
# Matched against the lower-cased command line with any encoded payload decoded (see decode_payloads).
BENIGN = [
    ("rdpsign service",
     r"invoke-command\s+-computername\s+\S+\s+-scriptblock\s*\{\s*rdpsign\.exe\s",
     "A web app has a certificate server sign the Remote Desktop (.rdp) files it hands out."),
    ("ZK simulation runs",
     r"\\windows\\temp\\zksimulaterun-",
     "ZK's application starts its own simulation programs from C:\\Windows\\Temp\\ZKSimulateRun-*."),
    ("profile backup",
     r"robocopy(\.exe)?\"?\s+\"?\\\\\S+\\c\$.{0,300}\\ssprofilebackup\$",
     "A profile-backup web app copies a user's folders from their PC to a backup share."),
    ("test-server deployment",
     r"psexec(\.exe)?\"?\s+\\\\\S+\s.{0,200}inetsrv\\appcmd\.exe\s+recycle\s+apppool|robocopy(\.exe)?\"?\s+\"?c:\\idages\\installapps\\",
     "A deployment page copies a build to a test web server and recycles its app pool."),
    ("MES export job",
     r"\\remoteexecution\\psexec\.exe\"?\s.{0,200}\\mes_to_cutrite",
     "A manufacturing (MES) application starts its CutRite export job on another server."),
    ("IIS slot release tool",
     r"\$env:agat_bg_command",
     "A release tool switches IIS sites on its target server through Microsoft.Web.Administration."),
    ("AD Connect sync",
     r"invoke-command\s+-computername\s+\S+\s+-scriptblock\s*\{\s*import-module adsync;\s*\(?start-adsyncsynccycle",
     "An IT portal asks the domain controller to run an Azure AD Connect sync."),
    ("open a web page",
     r"rundll32(\.exe)?\"?\s+url(\.dll)?,(openurl|fileprotocolhandler)\s+\"?https://",
     "Opens a web page in the browser, such as a sign-in page; nothing is downloaded or run."),
    ("document size check",
     r"^cmd(\.exe)?\s+/s\s+/c\s+\"for %f in \(\"[^\"]+\.(pdf|docx?|xlsx?|pptx?|msg|jpe?g|png|tiff?|txt|zip)\"\) do @echo %~zf\"$",
     "The application reads the size of an uploaded document."),
    ("Snipe-IT backup",
     r"mysqldump.{0,300}\bsnipeit\b",
     "Snipe-IT's built-in database backup."),
    ("service monitor",
     r"invoke-command\s+-computername\s+'[^']+'\s+-erroraction\s+stop\s+-scriptblock\s*\{\s*\$\w+\s*=\s*"
     r"(get-service\s+-name|get-scheduledtaskinfo\s+-taskname|get-ciminstance\s+win32_logicaldisk)\s"
     r".{0,400}write-output\s+'notfound'",
     "A monitoring web app checks a service, a scheduled task or the free disk space on its own servers."),
    ("invoice import task",
     r"schtasks\s+/(query|run)\s+/s\s+\\\\\S+\s+/u\s+\S+\s+/p\s+\S+\s+(/v /fo csv )?/tn concur請求書インポート",
     "An invoice-import application queries and starts its own scheduled task (Concur invoice import) on another server with a stored service account."),
    ("Oracle Text indexer",
     r"\\ctxhx\.exe\b",
     "Oracle Text's ctxhx.exe converts documents (PDF, Word, etc.) for full-text indexing; it runs many times as Oracle processes documents."),
    ("Oracle external procedure",
     r"extproc\S*\s+\(description=\(local=yes\)\(address=\(protocol=beq\)\)\)",
     "Oracle's extproc.exe handles external procedure calls via the BEQ protocol; it starts and stops frequently during normal Oracle operation."),
    ("Veeam Oracle RMAN plugin",
     r"rmanpluginmanager\.exe\s+--start-tcp-server\s+\d+",
     "Veeam Backup's Oracle RMAN plugin starts its local TCP management server."),
    ("Oracle temp probe",
     r"^cmd(\.exe)?\s+/[cC]\s+\"?echo\s+%temp%\"?\s*$",
     "Oracle health-check query that reads the TEMP environment variable via cmd.exe."),
]
BENIGN_RES = [(name, re.compile(rx)) for name, rx, _ in BENIGN]


def benign(text):
    """The name of the BENIGN entry the decoded, lower-cased command line matches, or None."""
    for name, rx in BENIGN_RES:
        if rx.search(text):
            return name
    return None

FAMILY_NOTES = {
    "payload_run": "The attacker downloaded a program or script and ran it, either in the same command (for example iex(irm ...) or mshta http://...) or later from where it was saved.",
    "ransomware": "Sophos CryptoGuard stopped a program that was encrypting the server's files. The program was often started by a scheduled task the attacker created, not by the web server. This also counts ransomware programs that Sophos detected, such as LockBit or Mallox.",
    "in_memory_code": "Sophos AmsiGuard blocked attacker code running inside the Oracle database process (oracle.exe) itself. In-memory exploits work this way: they start no new process.",
    "process_killing": "The attacker stopped programs (taskkill, Stop-Process) or services (net stop, sc stop): security products, other attackers' download tools and miners, or the web server itself.",
    "dropped_binary": "A shell started an uncommon program from a folder attackers use to stage files: Temp, Public, PerfLogs or ProgramData.",
    "c2_beacon": "A command that keeps contacting a remote server for instructions, or a Meterpreter session that Sophos detected.",
    "ransomware_staging": "The attacker deleted shadow copies or backups, or turned off Windows recovery. These are the usual steps just before files are encrypted.",
    "exfiltration": "The attacker collected data to take away, or sent it out: packed files into an archive or dumped a database into a staging folder or the website, or uploaded files to a remote server.",
    "cryptomining": "The attacker started a cryptocurrency miner (such as XMRig) or pointed the server at a mining pool. This also counts miners that Sophos detected.",
    "lateral_movement": "The attacker ran commands on, or copied files to, other machines in the network (PsExec, WMI, WinRM, admin shares).",
    "persistence": "The attacker created a scheduled task or service that starts a program from a staging folder, or added a program to a Run registry key.",
    "account_creation": "The attacker added a local user, or put one in the Administrators or Remote Desktop Users group.",
    "tunnel": "The attacker opened a tunnel or port forward from the server back to themselves (ngrok, frp, chisel, plink, netsh portproxy).",
    "webshell_placement": "The attacker wrote or renamed a web page (.aspx or similar) on the site, or tested which web folders they could write to. This also counts web shell files that Sophos detected.",
    "credential_dumping": "The attacker copied the places Windows keeps passwords: LSASS memory, or the SAM, SECURITY or NTDS.dit database, or ran a password-dumping tool such as Mimikatz or LaZagne. This also counts Mimikatz that Sophos detected.",
    "secret_hunting": "The attacker looked for passwords and keys left on the server: in the site's config files (web.config, appsettings.json, applicationHost.config), environment variables, saved Windows logins, the registry, private key or cloud credential files, and Oracle-specific credential stores (wallet, tnsnames.ora, listener password files).",
    "defense_evasion": "The attacker added Defender exclusions, turned protection or the firewall off, or cleared event logs.",
    "cloud_credential_theft": "The attacker asked the cloud provider's metadata service (169.254.169.254 on AWS and Azure, metadata.google.internal on Google Cloud) for the access token the server uses in the cloud.",
    "privilege_escalation_tool": "The attacker ran a potato tool or PrintSpoofer to go from the website's limited account to full control of the server (SYSTEM).",
    "payload_download": "The attacker downloaded a program or script to the server, but it was not seen running. The download came from a public IP address or a throw-away host such as a Cloudflare tunnel, or was written out in base64 pieces. This also counts malware that Sophos blocked in the web server or in a staging folder.",
    "internal_discovery": "The attacker looked beyond the server: listed domain admins and domain trusts, swept the network with ping, queried databases, or enumerated other Oracle listeners and TNS services to find lateral move targets.",
    "script_from_staging": "The attacker ran a script (VBScript, JavaScript, PowerShell) placed in a staging folder (Windows\\Temp, Public, ProgramData) via cscript.exe or wscript.exe.",
    "exploit_probe": "An exploit tool tested whether it can run commands: it echoed a marker string, asked for a sum, or wrote output to a temp file to read back.",
    "recon_burst": "Three or more different recon commands (such as whoami, ipconfig, systeminfo) within ten minutes.",
    "recon": "A single recon command, such as whoami or ipconfig.",
    "rule_hit": "A Sophos web-server rule (Access_1b, Access_3b or Persist_26c) blocked a command, or dr_persist_22a raised a case, and no other activity was seen.",
    "dr_persist_22a": "A dr_persist_22a detection below case-creating severity.",
}

# Known tool kits and campaigns, to group servers hit by the same actor.
CAMPAIGNS = [
    ("RCE-probe 'echo RCE:&set /a'", r"echo rce:&set /a"),
    ("NEMESIIS kit", r"nemesiis|endnmss|nemesis-relay"),
    ("HG-marker probe", r"echo hg[0-9a-f]{8}"),
    ("NMT-marker probe", r"echo nmt\d"),
    ("/cwhoami>Temp\\kXXXX.txt probe", r"/cwhoami>c:\\windows\\temp\\k[0-9a-f]{4}\.txt"),
    ("whoami > Temp\\KB2345.tmp probe", r"kb2345\.tmp"),
    ("cloud-metadata + machineKey kit", r"169\.254\.169\.254|metadata\.google\.internal|machinekey|get-childitem env: \| sort-object name"),
    ("149.104.111.71 loader", r"149\.104\.111\.71"),
    ("2.57.122.129 HTA loader", r"2\.57\.122\.129"),
    ("87.118.88.159 Chrome-1.exe loader", r"87\.118\.88\.159"),
    ("writable-folder probe (zz_probe.txt)", r"zz_probe\.txt"),
    ("nm-* implant (nm-helper / nm-dog / nm_svq)", r"\\nm[-_][a-z]+\.(exe|bat|conf)"),
    ("K1/HGKEY secret sweep", r"echo (k1|hgkey1) &&"),
]
CAMPAIGN_RES = [(name, re.compile(rx)) for name, rx in CAMPAIGNS]

ENCODED = re.compile(r"-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{40,})", re.I)
# Base64 echoed into a file and decoded later (certutil -decode), e.g. "echo QGVjaG8gb2Zm... > x.b64".
ECHOED = re.compile(r"echo\s+([A-Za-z0-9+/]{40,}={0,2})")
NUM = re.compile(r"[0-9a-f]{6,}|\d+")
SPACE = re.compile(r"\s+")

# A download that names the file it writes. Group "path" is the target file.
_P = r"\"?(?P<path>[^\s\"'|&;)]+\.(exe|dll|scr|bat|cmd|ps1|vbs|js|hta|msi|jar))\"?"
DOWNLOAD_TARGETS = [
    re.compile(r"certutil(\.exe)?\"?\s.{0,60}-urlcache.{0,40}https?://\S+\s+" + _P),
    re.compile(r"\bcurl(\.exe)?\"?\s.{0,200}(-o|--output)\s+" + _P),
    re.compile(r"\bwget(\.exe)?\"?\s.{0,200}-o\s+" + _P),
    re.compile(r"downloadfile\(\s*['\"]?\S+?['\"]?\s*,\s*['\"]?(?P<path>[^'\")]+\.(exe|dll|scr|bat|cmd|ps1|vbs|js|hta|msi|jar))"),
    re.compile(r"(invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b).{0,300}-outf(ile)?\s+" + _P),
    re.compile(r"bitsadmin.{0,40}/transfer\s+\S+\s+(/\S+\s+)*https?://\S+\s+" + _P),
    re.compile(r"start-bitstransfer.{0,300}-destination\s+" + _P),
]
# Words before a later mention of the downloaded file that show it being started, not hashed or deleted.
LAUNCH = re.compile(r"(\bstart\b(?!-)|\bcall\b|start-process|invoke-item|rundll32|regsvr32|wscript|cscript|mshta|msiexec|-file\s|&&\s*\"?$|&\s*\"?$|;\s*\"?$|\.\\$)")
NOT_LAUNCH = re.compile(r"-destination|-outf|-urlcache|--output|\s-o$|hashfile|-decode|\bdel\b|\berase\b|remove-item|\bcopy\b|\bmove\b|attrib|icacls|\btype\b|\bdir\b|test-path|get-item")
LAUNCHERS = {"rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "mshta.exe", "msiexec.exe", "powershell.exe",
             "pwsh.exe", "cmd.exe"}


def decode_payloads(cmdline):
    """Append the text of any -EncodedCommand payload or echoed base64 so the patterns can see inside it."""
    extra = []
    for blob in ENCODED.findall(cmdline):
        try:
            extra.append(base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le", "replace"))
        except ValueError:
            pass
    for blob in ECHOED.findall(cmdline):
        try:
            text = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8")
        except ValueError:
            continue
        if text.isprintable() or "\n" in text:
            extra.append(text)
    text = cmdline + (" || " + " ".join(extra) if extra else "")
    # '+' string joins and cmd quote tricks such as c"e""r""t""u""t""i""l" hide the command name from the patterns.
    text = text.lower().replace("'+'", "").replace('""', "")
    return re.sub(r'(?<=[\w-])"(?=\w)', "", text)


GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def normalise(cmdline):
    """Collapse GUIDs, numbers and hex runs so repeated runs of one command count together. A GUID goes first and
    whole: collapsing only its digit runs would leave letters such as "4be6" -> "#be#" that differ from run to run."""
    return SPACE.sub(" ", NUM.sub("#", GUID.sub("<guid>", cmdline.lower()))).strip()[:300]


def download_targets(text):
    """Files a download command writes, as (lower-cased path, position just after the download)."""
    out = []
    for rx in DOWNLOAD_TARGETS:
        for m in rx.finditer(text):
            out.append((m.group("path").strip("\"'"), m.end()))
    return out


def basename(path):
    return re.split(r"[\\/]", path)[-1]


def runs_inline(text, target, after):
    """True when the same command line starts the downloaded file after downloading it."""
    name = basename(target)
    for m in re.finditer(re.escape(name), text[after:]):
        before = text[max(0, after + m.start() - 80):after + m.start()]
        # Drop the folder in front of the file name, so "&& c:\temp\x.exe" reads as "&&".
        before = re.sub(r"[\w:.\\/~%$-]*$", "", before).rstrip("\" ")
        if LAUNCH.search(before) and not NOT_LAUNCH.search(before[-40:]):
            return True
    return False


_cache = {}


def classify(cmdline):
    """Return (families, campaigns, download targets, readable text) for one command line, cached."""
    hit = _cache.get(cmdline)
    if hit is None:
        text = decode_payloads(cmdline)
        families = [] if benign(text) else [name for name, rx in FAMILY_RES if rx.search(text)]
        targets = download_targets(text) if "payload_download" in families else []
        if any(runs_inline(text, t, end) for t, end in targets) and "payload_run" not in families:
            families.append("payload_run")
        campaigns = [name for name, rx in CAMPAIGN_RES if rx.search(text)] if families else []
        hit = (families, campaigns, [t for t, _ in targets], text)
        if len(_cache) < 400_000:
            _cache[cmdline] = hit
    return hit


# Families that only count on a server with another tiered activity. A runtime ending its child processes
# ("taskkill /pid 1234 /t /f") or an update stopping its own service looks the same as an attacker doing it.
NEEDS_ANOTHER = {"process_killing"}


def tier_of(families):
    """The most serious tier among the families, or None when none of them places a server in a tier."""
    tiers = [TIER[f] for f in families if TIER.get(f)]
    if not any(TIER.get(f) for f in families if f not in NEEDS_ANOTHER):
        return None
    return min(tiers) if tiers else None
