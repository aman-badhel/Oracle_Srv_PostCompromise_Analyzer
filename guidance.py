"""
Guidance for the impact assessment: what to do about each subtype once it has been seen on a server. Hand-written; edit here.

  GUIDANCE          per activity (the classifier's family): used for every subtype of the activity that has no text of its own
  SUBTYPE_GUIDANCE  per kind, method or split of an activity, with the same keys as impact_assessment.SUBTYPE_CAPABILITIES and SPLITS:
                    (activity, MITRE technique) for a kind, (activity, name) for a method, (activity, split id) for a split

Each text says what to remove, what to rotate or reset, and where else to look. Patching the flaw and restarting the Oracle database server are
assumed in every one of them; what is written here is what is left to do after that.
"""

GUIDANCE = {
    "payload_run":
        "Treat the server as compromised, not just exposed. Isolate it, find what was run (the file's hash, the process chain, the network connections it made) and remove it together with anything that starts it again "
        "(tasks, services, Run keys). Search the estate, and other customers, for the same file hash and the address it contacted. If the payload cannot be identified, or the server cannot be shown to be clean, rebuild it from a known-good "
        "image and restore only data from backup. Then rotate every secret the server held (see the Secret Theft and Credential Dumping rows) and check the machines it can reach.",
    "dropped_binary":
        "Copy and hash the file before removing it, so it can be identified and searched for across the estate. Delete it, then look for what refers to its path: scheduled tasks, services, Run keys, and the commands in this report that started it. "
        "Check its network connections for a C2 address to block. If nothing says what it was, rebuild the server rather than trusting a clean-up.",
    "c2_beacon":
        "Block the destination at the firewall, proxy and DNS, then find the process that beacons and what starts it, and remove both. A beacon means interactive access: assume credentials were taken and other machines were visited. "
        "Review the server's outbound connections from the first beacon, and the machines it could reach. Rebuild the server if the full extent cannot be established.",
    "ransomware":
        "Isolate the server and every machine it can reach now, and start incident response. Find where the encrypting program was started (it may be a scheduled task or service the attacker made, outside the Oracle database server's process tree) "
        "and look at the other machines it could have reached. Recover from offline backups, not by patching; check that the backups were not touched. Find out whether data was taken before the encryption, as that decides who has to be told. "
        "Rotate all credentials the server held, and do not bring it back without a rebuild.",
    "ransomware_staging":
        "Treat it as ransomware about to run: isolate the server now and escalate to incident response. Check what was deleted and whether it can be recovered (vssadmin list shadows, bcdedit /enum, wbadmin get versions), and confirm that the backups "
        "are offline and intact. Look for tasks or services the attacker made to start the encryption, and for movement to other machines. Rebuild afterwards.",
    "exfiltration":
        "Find what was archived or uploaded: the archive's name, size and location, the destination host and the volume sent (firewall and proxy logs). Block the destination, keep the archives as evidence, and list what was in the folders or database that was read. "
        "That decides who has to be told (customers, regulators) and which credentials and keys in the data must be changed.",
    "cryptomining":
        "Stop and remove the miner and everything that starts it (tasks, services, WMI subscriptions), and block the pool addresses. A miner arrives with the same access as any other payload, so treat the server as compromised: "
        "check for credential theft and other tools, and rebuild if its state cannot be trusted. Check CPU load and, on a cloud server, the bill, for how long it ran.",
    "webshell_placement":
        "Find every web shell / OS command injection, not only the one seen: list files in the web roots created or changed since the first attack (.aspx, .ashx, .asmx, .config, .dll in bin, App_Code) and compare them with the deployed source. "
        "Check web.config and applicationHost.config for added handlers and modules, and global.asax. Use the Oracle logs to see which requests reached the shells, when, and from where, as they show what the attacker ran. "
        "Redeploy the site from source control rather than editing the live files, and rotate the machine key and the secrets in the site's configuration (see the Secret Theft rows).",
    "in_memory_code":
        "Patch and recycle the app pool: the code lives only in memory. Because no file was written, check what could bring it back: the site's assemblies and bin folder, Oracle modules (appcmd list modules), web.config handlers, and the machine key, "
        "which is what a forged ViewState request needs. Rotate the key if a deserialization exploit is suspected. Use the Oracle log to find the request that triggered it and its source.",
    "process_killing":
        "Find what was stopped (the security agent, a backup service, a database) and start it again, then check that protection is on and tamper protection is still enabled. Killing the defences is usually done just before a payload or ransomware, "
        "so look at what ran on the server next.",
    "tunnel":
        "Block the destination at the perimeter, then stop the tunnel process and remove its file and what starts it. Remove port proxy rules (netsh interface portproxy show all, then reset) and any firewall rule that opened the port. "
        "A tunnel gives the attacker a route into the network from outside, so review what came in through it and check the machines behind this server for lateral movement.",
    "cloud_credential_theft":
        "The token expires in hours, but it works until then with the role's rights. Review the cloud audit log (CloudTrail, Azure Activity Log, GCP audit log) for use of the instance's role from addresses that are not the server's, and revoke the role's sessions. "
        "Cut the role's permissions to what the workload needs, and require IMDSv2 (or the platform's equivalent) with a hop limit of 1 so a web shell / OS command injection cannot read the token. Rotate any long-lived keys on the server too.",
    "internal_discovery":
        "The attacker was looking at the domain and the network: who the administrators are, how domains trust each other, which hosts answer. Check the domain and the hosts they looked at for what came next, and watch for sign-ins to other machines "
        "from this server. On its own it needs no clean-up, but it shows an operator at the keyboard, so look for the other rows seen on this server.",
    "exploit_probe":
        "Confirm that the patch is on and that the server was vulnerable: look in the Oracle logs for the probing requests and for any that returned a success, and for the output files a probe leaves in the temp folder. "
        "Block the source addresses, and check the server for the activities that follow a successful probe.",
    "script_from_staging":
        "Recover the script from the staging folder (C:\\Windows\\Temp, Public, or ProgramData) and analyse it: what did it connect to, what files did it write, what processes did it start. "
        "If the file is gone, check the Oracle database server logs and the process tree for what ran after the script. Remove the script and all files it dropped, block the addresses it contacted, and treat the server as fully compromised.",
    "recon_burst":
        "Several recon commands in minutes is an operator at the keyboard. Look at what ran on the server afterwards (a web shell / OS command injection, new files, a payload), block the source addresses from the Oracle logs, and treat the server as compromised until shown otherwise.",
    "recon":
        "A single recon command is weak evidence on its own, as administrators and monitoring tools run them. Look at where it came from (the process chain under oracle.exe) and at what else ran on the server around it. "
        "If it is part of an attack, handle it as a Recon Burst.",
    "payload_download":
        "The file was fetched but not seen running. Find it on disk (the command shows where it was written), hash and remove it before it is started, and block the host or address it came from. "
        "Search the estate for the hash and the address, and check whether it was started by a task or from another path.",
    "privilege_escalation_tool":
        "The attacker held SYSTEM for as long as the tool's process lived, so treat everything SYSTEM can reach as exposed: look for what a SYSTEM process would have installed (services, tasks, accounts) and for credential dumping on the same server. "
        "Remove the tool and search for its hash. To shut the route, run app pools as ApplicationPoolIdentity with the fewest rights, disable the Print Spooler service where it is not needed, and keep the server patched.",
}

SUBTYPE_GUIDANCE = {
    # --- Maintaining Access
    ("persistence", "T1053.005"):
        "List the tasks (schtasks /query /v /fo csv, Get-ScheduledTask) and the TaskScheduler Operational log (106 created, 140 updated, 200 and 201 run). Delete the attacker's task and the program it runs, and check the account it runs as "
        "and rotate it if it holds a password. Look for hidden tasks too: files in C:\\Windows\\System32\\Tasks with no entry under the TaskCache registry key, or the other way round. A task usually has a sibling (a second task, a service, a Run key), so keep looking after the first.",
    ("persistence", "T1543.003"):
        "List the services (sc query, Get-CimInstance Win32_Service) and look for System 7045 and Security 4697 events for the new service. Stop and delete it (sc delete), delete its program, and check that its recovery actions do not start it again. "
        "A service often runs as SYSTEM, so also look for what it did and for credential theft on the same server.",
    ("persistence", "T1547.001"):
        "Delete the value from the Run and RunOnce keys in HKLM and in every user's hive (HKU), and the files in the Startup folders, then the program the value points to. Look at the other autorun places as well (Winlogon, IFEO, services, tasks). "
        "The key only starts when someone signs in, so check which accounts have, and what ran.",
    ("account_creation", "local_account"):
        "Delete the account (net user <name> /delete) and its profile folder, after finding when it was made (Security 4720), by whom, and what it did (4624 and 4625 sign-ins, processes it ran). "
        "Check the group changes that followed, and list other accounts made in the same period.",
    ("account_creation", "admin_group"):
        "Remove the account from the Administrators group (Security 4732 shows when and by what) and delete it if it is the attacker's. Review the group's other members and the sign-ins of the account, "
        "and if an existing account was added, reset its password and check where else it is used.",
    ("account_creation", "rdp_group"):
        "Remove the account from Remote Desktop Users and delete it if it is the attacker's. Find out where RDP can be reached from and close that (firewall, VPN only, NLA, a jump host). "
        "Check Security 4624 type 10 and the TerminalServices-RemoteConnectionManager log (1149) for sign-ins, and for tunnels that carry RDP.",
    ("account_creation", "domain"):
        "A domain change needs domain administrator rights, so treat those credentials as stolen. On the domain controllers, find the change (Security 4720, 4728, 4732, 4756) and who made it, remove the account or membership, "
        "review every privileged group (Domain Admins, Enterprise Admins, Administrators, AdminSDHolder) and reset the credentials used. Treat the domain as compromised until the review is done.",
    ("account_creation", "disguised"):
        "Delete the account, then look for siblings: accounts that end in $ and are not computer accounts (compare with Active Directory), and services, tasks and accounts named like system components. "
        "A disguised name shows an operator who plans to stay, so review the server's persistence and the other rows seen on it.",
    ("account_creation", "other"):
        "Read the command to see what was changed, and handle it as the matching row (a new account, a group change, a domain change). Check the server's local users and the Administrators and Remote Desktop Users groups "
        "(net user, net localgroup) for accounts nobody can account for, and delete them. If it cannot be decided, treat any account the command names as the attacker's, look at its sign-ins and what it ran, "
        "and reset the passwords of the administrator accounts on the server.",

    # --- Moving Laterally
    ("lateral_movement", "T1053.005"):
        "The target is in the command (/s <host>). On each target, list the tasks (schtasks /query /s), look at Security 4698 and TaskScheduler 106, delete the task and examine the program it ran. "
        "Treat the account that was used as stolen and reset it. Check the targets' sign-ins (4624 type 3) for what else came from this server.",
    ("lateral_movement", "T1569.002"):
        "On each target, look for new services (System 7045, Security 4697; names such as PSEXESVC or random strings), delete them and the programs they ran, and check what those did. "
        "The account used has administrator rights on the target, so reset it and check the other machines it can reach.",
    ("lateral_movement", "T1047"):
        "On each target, look at what WmiPrvSE.exe started, at WMI-Activity Operational (5857, 5860, 5861) and at WMI event subscriptions (filter, consumer and binding), which can be left as persistence, and remove them. "
        "Reset the account that was used and limit who can reach WMI (firewall, DCOM and WMI permissions).",
    ("lateral_movement", "T1021.006"):
        "On each target, check Microsoft-Windows-WinRM/Operational (91, 168), what wsmprovhost.exe started, and PowerShell 4104 for what was run. Reset the account that was used. "
        "Allow WinRM only from administration hosts, and turn on PowerShell script block logging if it is off.",
    ("lateral_movement", "T1021.002"):
        "On each target, look at Security 5140 and 5145 for C$ and ADMIN$ access from this server, and for files written there (often a tool or script run just after). Remove them and what they started. "
        "Reset the account that was used, make local administrator passwords unique per machine (LAPS), and block SMB between servers that have no reason to talk to each other.",
    ("lateral_movement", "T1021.001"):
        "On each target, check Security 4624 type 10 and TerminalServices-RemoteConnectionManager 1149 for sessions from this server, end them, and see what ran in them. Reset the account that was used. "
        "Limit RDP to a jump host or VPN, require NLA, and block it between servers.",
    ("lateral_movement", "T1021"):
        "Find which remote service was used (the command shows it) and treat it as the matching row above: look at the target machines, not only this server, remove what was left there, and reset the account used. "
        "Every machine the account can reach needs the same check.",

    # --- Credential Dumping
    ("credential_dumping", "lsass"):
        "Reset the password of every account that signed in to the server since it started (Security 4624, query user, net session), privileged accounts first. If a domain administrator signed in, treat the domain as exposed and reset krbtgt twice. "
        "Find the dump file and remove it, and check that it did not leave the server. Turn on LSA protection (RunAsPPL) and Credential Guard, and stop administrators signing in to Oracle database servers.",
    ("credential_dumping", "sam"):
        "Reset the local administrator and other local account passwords on this server and on every server that shares them, and make them unique per machine (LAPS). Disable local accounts that are not needed, "
        "find the saved hive files and remove them, and check the other servers from the same image or script for use of the hash (4624 type 3 with the local account).",
    ("credential_dumping", "security"):
        "Reset the password of every account that services and tasks on the server run as, the auto-logon account if one is set, and the users whose domain logons were cached. Reset the machine account (Reset-ComputerMachinePassword) "
        "and move services to group managed service accounts. Find the saved hive files and remove them.",
    ("credential_dumping", "ntds"):
        "This is a domain compromise: start incident response. Reset krbtgt twice (waiting out the ticket lifetime between the two resets), then every privileged and service account, then all users. "
        "Look for the persistence the attacker may have left in the domain (golden tickets, DCSync rights, AdminSDHolder, GPOs, new privileged accounts) and review or rebuild the domain controllers.",
    ("credential_dumping", "tool"):
        "If the tool ran, handle it as an LSASS dump: reset every account that signed in to the server, and the passwords saved by users there (browsers, mail clients, admin tools). If it was only detected, find the file, "
        "remove it, and check process creation events, Prefetch and AmCache for whether it ran before concluding that nothing was taken.",
    ("credential_dumping", "procdump"):
        "Find which process was dumped (the command gives a process id; match it to the process list at that time) and where the .dmp file is. Remove it and check that it was not copied away. "
        "Treat the secrets of the dumped process as stolen: for oracle.exe the machine key, tokens and connection strings, for SQL Server its logins and data.",
    ("credential_dumping", "boot_key"):
        "On its own it gives nothing, but it is the second half of a SAM or SECURITY theft. Look for those saves before and after it, possibly from another process, and until shown otherwise handle the server as one that lost its local hashes and LSA secrets (see those rows). "
        "Remove the saved file.",
    ("credential_dumping", "other"):
        "Read the command to see which store it targets and handle it as the matching row (LSASS, SAM, SECURITY, NTDS.dit). If that cannot be decided, reset the accounts that signed in to the server and the service accounts it uses.",

    # --- Secret Theft
    ("secret_hunting", "machine_key"):
        "Rotate the machineKey (validationKey and decryptionKey) on every server that shares it, in web.config and in Oracle Manager > Machine Key, then restart the app pools. Until it is rotated a forged ViewState gives code execution again, "
        "so this matters more than the patch. Expect sessions and forms tickets to be invalidated. Check the other sites on the server and the web farm, and look for web shell / OS command injections and persistence the key could have installed.",
    ("secret_hunting", "app_config"):
        "Change every database, service and mail password that is in the configuration files the attacker could read, and update the connection strings. Review the database's and the services' own logs for sign-ins from outside the Oracle database server, "
        "and for changes to data. Move the secrets out of the files (protected configuration sections, or a secrets store) so the next compromise does not hand them over.",
    ("secret_hunting", "iis_config"):
        "Reset the password of each app pool and virtual directory account that uses a custom identity (appcmd set apppool /processModel.password), and of any account whose login is in applicationHost.config. "
        "Move to ApplicationPoolIdentity or group managed service accounts, and check where else those accounts are used.",
    ("secret_hunting", "windows_creds"):
        "Treat each account listed as exposed and reset its password. Remove the saved logons (cmdkey /delete), turn off AutoAdminLogon and clear DefaultPassword from the Winlogon key, "
        "and check the sign-ins of those accounts (4624) for use from this server or from outside.",
    ("secret_hunting", "cloud_keys"):
        "Deactivate and replace each key found (IAM access keys, service principal secrets, service account keys), then review the cloud audit log from the first possible use for what they did. "
        "Delete the users, roles, keys and resources created with them, and check for changes to policies. Use roles or managed identities with short-lived credentials where possible.",
    ("secret_hunting", "api_keys"):
        "Revoke and reissue each key at its provider, and put the new one in a secrets store, not in source or a configuration file. Check each provider's usage and billing records from the time of the attack for calls that were not the application's, "
        "and restrict the keys that are issued (scope, source address).",
    ("secret_hunting", "private_keys"):
        "Replace each certificate with one made from a new private key, and revoke the old one with the CA. Remove each stolen SSH public key from authorized_keys on every host that trusted it and make new key pairs with a passphrase. "
        "For a code-signing key, revoke it and review what has been signed since. Remove the key files from the Oracle database server.",
    ("secret_hunting", "env_vars"):
        "Find out what the environment held (the application's deployment settings show which variables it is given) and rotate every secret in it. Then give the application its secrets from a secrets store, "
        "and review the services those secrets open (database, cloud, pipelines) for use from outside.",
    ("secret_hunting", "remote_tools"):
        "Treat the hosts named in the saved sessions, and the accounts that were saved, as exposed. Reset the saved passwords and replace the keys, remove the saved sessions from the server, "
        "and check those hosts' authentication logs for sign-ins from this server. Change the TeamViewer or Splashtop password and ID where they are used.",
    ("secret_hunting", "other"):
        "Read the command to see what was searched for and what it could have found (the search terms say which kind of secret), and handle it as the matching row. If that cannot be decided, "
        "rotate the secrets the application uses: database logins, keys, tokens and the machine key.",

    # --- Evading Defenses
    ("defense_evasion", "T1562.001"):
        "Put protection back and check it: re-enable what was turned off, remove the exclusions that were added (Get-MpPreference for Defender, and the Sophos exclusion list), and check that tamper protection is on. "
        "An exclusion means the attacker put files in that folder, so scan it and look at what ran from it.",
    ("defense_evasion", "T1562.004"):
        "Review the firewall rules and profile settings changed since the attack (Get-NetFirewallRule, netsh advfirewall show allprofiles, Windows Firewall 2004 and 2005 events), put the profile back on and delete the added rules. "
        "Find out which port the rule opened (RDP, a tunnel, a listener) and check for what used it.",
    ("defense_evasion", "T1070.001"):
        "The evidence is gone from the server, so collect what remains: Sophos telemetry, a SIEM or forwarded logs, Oracle logs on disk, the file system's time stamps, Prefetch and backups of the event logs. Security 1102 and System 104 give the time of the clearing. "
        "Assume the attacker did more than can be seen, and widen the review of this server and the ones it could reach.",

    # --- Escalating Privileges (methods)
    ("privilege_escalation_tool", "DCOM Abuse"):
        "Remove the tool and search for its hash. Assume SYSTEM was reached: look for services, tasks and accounts it installed and for credential theft on the same server. "
        "Keep the server patched, and run app pools with the fewest rights so their identity cannot be turned into SYSTEM.",
    ("privilege_escalation_tool", "Print Spooler Abuse"):
        "Disable the Print Spooler service on every server that does not print (it is rarely needed on a Oracle database server), remove the tool and search for its hash. Assume SYSTEM was reached: look for what a SYSTEM process would have installed "
        "and for credential theft.",
    ("privilege_escalation_tool", "EFS Abuse"):
        "Remove the tool and search for its hash, and apply the patches for the EFS RPC abuse (and block the EFSRPC pipe with RPC filters where it is not needed). Assume SYSTEM was reached: look for services, tasks and accounts it installed and for credential theft.",
    ("privilege_escalation_tool", "Several Methods"):
        "The tool tries more than one route (DCOM, Print Spooler, EFS), so closing one is not enough: disable the Print Spooler where it is not needed, patch, run app pools with the fewest rights, remove the tool and search for its hash. "
        "Assume SYSTEM was reached and look for what it installed and for credential theft.",
    ("privilege_escalation_tool", "Privilege Check"):
        "The command only checks whether the account has the rights these tools need (SeImpersonatePrivilege), which is a step before an attempt. Look for a potato tool on the same server, and for later activity as SYSTEM. "
        "Run app pools as ApplicationPoolIdentity with the fewest rights.",
    ("privilege_escalation_tool", "Other Potato Tool"):
        "Remove the tool and search for its hash. Assume SYSTEM was reached: look for services, tasks and accounts it installed and for credential theft on the same server, and tighten the app pool's rights.",
}
