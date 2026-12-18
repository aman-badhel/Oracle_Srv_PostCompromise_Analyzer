"""
What each RuntimeTechnique records, and how to hunt with it: a short description, whether it is generic, and the fields to use.

Read from the rules (labs.ldp.cix.rules: the handlers in t_*.lua that call Labs.TTP.TechniqueData:Init and Report.RecordTechnique, and
FlattenTechniqueEvents in f_report.lua, which decides which runtime_activity_iceberg columns a technique fills). Only techniques seen on
the intrusion set are listed. A technique missing from INFO is shown without a description.

  desc      what has to happen for it to fire, in a sentence
  generic   True when the handler records ordinary activity with little gating, so seeing it proves little and a hunt must add filters
  why       the reason it is generic
  fields    "column = what it holds for this technique" (columns of runtime_activity_iceberg; event_data is JSON, read with
            json_extract_scalar(event_data, '$.key')). Entries marked "probably" or "not verified" were not confirmed in the code.
  match     the column to apply the subtype's command text to (see TERMS in hunting_tips.py), or None when the technique is not a command
  narrow    filters that make the technique specific
  trigger   where the rule raises it, for whoever maintains this file

For a technique raised on a process start, process_* is the NEW process and parent_process_name the launcher, so oracle.exe is the parent.
Several techniques only record in Monitor or Aggressive mode, or are sampled: finding nothing is then weak evidence.
Hand-checked entries can be edited here; regenerating from the rules would overwrite them.
"""

INFO = {'amsi_reflective_dotnet': {'desc': 'AMSI scanned a reflectively loaded .NET assembly in a process that was recently written or runs a recently '
                                    'written file.',
                            'fields': ['technique_value = process command line (monitor-mode handler) or first 50 chars of scan content '
                                       '(aggressive-mode handler)',
                                       'event_data = content_hash, script_start (monitor handler); associated_evidence (aggressive handler)',
                                       'process_name = process that loaded the assembly',
                                       'file_path = content name or path of scanned content (AmsiScanRequest, likely)'],
                            'generic': False,
                            'match': 'process_command_line',
                            'narrow': ["process_name = 'oracle.exe'"],
                            'trigger': 'AmsiScanRequest with DotNet content in monitor mode (t_detect_evade.lua:5940, target file written within 10 '
                                       'days) or aggressive mode (t_detect.lua:1736); AMSI scan evidence required.',
                            'why': ''},
 'amsi_scan': {'desc': 'An AMSI scan of a script or .NET assembly produced VDL runtime-technique evidence; recorded for evidence, not as a '
                       'detection.',
               'fields': ['technique_value = script path (content_name), else first 100 chars of the decoded script, else the process path',
                          "json_extract_scalar(event_data,'$.script_start') = decoded start of the script (static path)",
                          "json_extract_scalar(event_data,'$.associated_evidence') = array of 'description (identity - technique)'",
                          "json_extract_scalar(event_data,'$.app_name') = AMSI app (PowerShell, DotNet, VBScript...)"],
               'generic': True,
               'match': 'technique_value',
               'narrow': ["json_extract_scalar(event_data,'$.app_name') = 'DotNet' for reflective loads",
                          "process_name = 'oracle.exe' or parent_process_name = 'oracle.exe'",
                          'filter on a specific identity string in associated_evidence'],
               'trigger': 'RecordTechnique_Static.OnAmsiScanRequest (t_techniques.lua:351, legacy path line 115) when labs.runtimeTechniques is set, '
                          'once per day per content name or hash.',
               'why': 'Identities match common script features such as obfuscation markers and embedded payloads, so benign automation scripts '
                      'match; sample is Azure plugin PowerShell.'},
 'amsi_scan_detection': {'desc': 'An AMSI scan matched a VDL detection identity (G/MitreTTP-B), which also raises a detection. This is the '
                                 'higher-signal AMSI form.',
                         'fields': ['technique_value = script path (content_name), else first 100 chars of the decoded command',
                                    "json_extract_scalar(event_data,'$.associated_evidence') = array of 'description (identity - technique)'",
                                    "json_extract_scalar(event_data,'$.decoded_script_start') = decoded script start",
                                    "json_extract_scalar(event_data,'$.app_name') = scanning app"],
                         'generic': False,
                         'match': 'event_data',
                         'narrow': ["technique_type = 'amsi_scan_detection' separates detections from amsi_scan evidence",
                                    "json_extract_scalar(event_data,'$.associated_evidence') LIKE '%TTP/1049-A%' for one identity"],
                         'trigger': 'ReportDetection_Static.OnAmsiScanRequest (t_detect.lua:643) via _ReportVdlDetection when '
                                    'labs.staticTTPDetections is set, once per day per script name or hash; skipped in COUNT phase.',
                         'why': ''},
 'amsi_script_content': {'desc': 'AMSI scanned script text (not .NET) and the start of the decoded script was captured.',
                         'fields': ['technique_value = first 100 chars of decoded script start',
                                    'event_data = decoded_script_start, script_path (content name), content_hash, associated_evidence (matched TTP '
                                    'evidence)',
                                    'process_name = process that submitted the script',
                                    'file_path = script path or content name (AmsiScanRequest)'],
                         'generic': True,
                         'match': 'technique_value',
                         'narrow': ['event_data associated_evidence non-empty', "parent_process_name = 'oracle.exe'"],
                         'trigger': 'AmsiScanRequest with scan evidence SCRIPTSTART; skips benign/system scripts, allowed hashes and live response; '
                                    'recorded in aggressive mode, or in monitor mode only when the script has a content name (t_detect.lua:1725).',
                         'why': 'Any non-allowlisted script scanned by AMSI (PowerShell, VBScript, JScript) qualifies; only a script name or '
                                'evidence narrows it.'},
 'asymmetric_crypto_tls': {'desc': 'A process opened an outbound TLS connection whose server certificate is invalid (self-signed, expired); in AAC '
                                   'mode any TLS connection.',
                           'fields': ['technique_value = remote IP',
                                      'destination_ip / destination_port = TLS server',
                                      'event_data.certificate_issuer / certificate_subject / certificate_thumbprint = server certificate',
                                      "technique_summary says 'valid' or 'invalid' server certificate"],
                           'generic': True,
                           'match': 'destination_ip',
                           'narrow': ["technique_summary like '%invalid server certificate%'",
                                      "parent_process_name = 'oracle.exe'",
                                      "process_name in ('powershell.exe','cmd.exe','python.exe')"],
                           'trigger': 't_detect_network.lua:2901 in OnTlsTransactionStarted: server cert present, non-loopback, (2026.1+ and cert '
                                      'invalid) or AAC, benign issuers/domains excluded, throttled per spid+IP+port per day (GA).',
                           'why': 'In AAC mode any TLS connection qualifies, and in GA any invalid certificate does; self-signed internal services '
                                  'are common and benign.'},
 'auth_rdp_tunneling': {'desc': 'A process connected to loopback RDP (127.0.0.1:3389) and a RemoteInteractive logon from 127.0.0.1/::1 followed, '
                                'meaning RDP was tunnelled through that process.',
                        'fields': ['technique_value = command line of the tunnelling process',
                                   'process_name/process_command_line = the process holding the loopback RDP connection',
                                   'account_name / account_domain = user that logged on (probably, from the attached Auth event)',
                                   'source_ip = 127.0.0.1 (loopback logon source, probably)'],
                        'generic': False,
                        'match': 'process_command_line',
                        'narrow': ["exclude svchost.exe with '-k tsgateway' (RD Gateway, seen in sample data)", "parent_process_name = 'oracle.exe'"],
                        'trigger': 't_detect_network.lua:2089 in OnAuthSuccess: LogonType RemoteInteractive from loopback, matched to a recent '
                                   'IpConnect to 127.0.0.1:3389; Program Files processes skipped; once per cmdline+user per day.',
                        'why': ''},
 'dcsync_client': {'desc': 'A process sent a DRSUAPI DsGetNCChanges (directory replication) request to a remote server, detected by IPS rule '
                           '2309331.',
                   'fields': ['technique_value = IP of the server asked to replicate',
                              'destination_ip = same server (from the Network event)',
                              'process_name = process sending the request (lsass.exe suggests DC replication)',
                              'event_data.ips_rule_id / ips_detection_message = IPS signature'],
                   'generic': False,
                   'match': 'destination_ip',
                   'narrow': ["process_name != 'lsass.exe'", "parent_process_name = 'oracle.exe'"],
                   'trigger': 't_detect_creds.lua:874 in OnNetwork: outbound flow with IPS rule 2309331; process not under Program Files; recorded '
                              'even for genuine lsass.exe (DC to DC); once per spid+remote IP per day.',
                   'why': ''},
 'dcsync_server': {'desc': 'A DRSUAPI DsGetNCChanges request arrived inbound from a client IP, detected by IPS rule 2309331.',
                   'fields': ['technique_value = client IP that requested replication',
                              'source_ip / destination_ip = client / local (Network event fields)',
                              'process_name = listener process (lsass.exe expected on a DC)',
                              'event_data.ips_rule_id / ips_detection_message = IPS signature'],
                   'generic': False,
                   'match': 'technique_value',
                   'narrow': ['client IP is not a known domain controller'],
                   'trigger': 't_detect_creds.lua:2575 in OnNetwork: inbound flow with IPS rule 2309331; one record per client IP per day; recorded '
                              'for any listening process (the detection layer later requires lsass).',
                   'why': ''},
 'dcsync_server_replication': {'desc': 'A directory-service access event on a DC showed a replication-rights GUID (Get-Changes, Get-Changes-All, '
                                       'Get-Changes-In-Filtered-Set) used by a non-excluded account, correlated with a logon.',
                               'fields': ['technique_value = account name that requested replication',
                                          'account_name / account_domain = account (from event data)',
                                          'source_ip = logon source IP (from the attached Auth event, probably)',
                                          'event_data.operation = which replication right was used'],
                               'generic': False,
                               'match': 'technique_value',
                               'narrow': ["technique_value not ending in '$' (user rather than DC account)",
                                          "json_extract_scalar(event_data,'$.operation') = 'DS-Replication-Get-Changes-All'"],
                               'trigger': 't_detect_creds.lua:2483 in OnDirectoryServiceAccess: Properties contains a DS-Replication GUID, '
                                          'msol_/service accounts excluded, computer accounts only if NTLM; once per account+IP per day.',
                               'why': ''},
 'diskshadow_script_execution': {'desc': 'diskshadow.exe was run with /s to execute a script file, which can delete shadow copies or expose volumes '
                                         'for theft.',
                                 'fields': ['technique_value = full diskshadow command line, including the script path',
                                            'process_command_line = same',
                                            'parent_process_name = what launched diskshadow',
                                            "technique_summary = '<parent> executed <script path> using diskshadow.exe.'"],
                                 'generic': False,
                                 'match': 'process_command_line',
                                 'narrow': ['script path under appdata, users public, or a recently written file',
                                            'parent_process_name not a backup agent'],
                                 'trigger': 'ProcessCreate of diskshadow.exe with -s or /s and a script path, not from excluded backup tools; 1/day '
                                            'per cmdline+parent (t_detect_evade.lua:3033).',
                                 'why': ''},
 'dll_service_hijack': {'desc': 'A recently written, low-reputation, non-Microsoft DLL was loaded into a high-reputation service process.',
                        'fields': ['technique_value = path of the DLL loaded',
                                   'file_path = DLL path (likely)',
                                   'process_path = the service process that loaded it',
                                   'event_data = dll_path, exe_path, dll_dropper_path (process that wrote the DLL)'],
                        'generic': False,
                        'match': 'file_path',
                        'narrow': ["json_extract_scalar(event_data,'$.dll_dropper_path') LIKE '%oracle.exe'"],
                        'trigger': 'FileSyncSection (DLL image load) where loader and its parent are high rep, loader is via services, DLL is '
                                   'low-rep/PUA, not Microsoft-signed, written less than 1 day ago (t_detect_evade.lua:401).',
                        'why': ''},
 'dll_sideloading_generic': {'desc': 'A freshly dropped low-reputation DLL was loaded by an EXE that the same process dropped at about the same '
                                     'time.',
                             'fields': ['technique_value = path of the sideloaded DLL',
                                        'process_name / process_path = the EXE that loaded the DLL',
                                        'event_data dll_path / exe_path = DLL and EXE paths',
                                        'event_data dll_dropper_path / exe_dropper_path = processes that wrote the DLL and the EXE'],
                             'generic': False,
                             'match': 'technique_value',
                             'narrow': ["json_extract_scalar(event_data,'$.dll_dropper_path') like '%oracle.exe'",
                                        'exclude dotnet.exe builds (dev output is a large share of the data)'],
                             'trigger': 'FileSyncSection (DLL load) for a low/unknown/PUA DLL, DLL and EXE written by the same non-installer process '
                                        'within 1 minute, DLL under 5 minutes old; 1/day per DLL+EXE path (t_detect_evade.lua:196).',
                             'why': ''},
 'dll_sideloading_high_rep_process': {'desc': 'A low-reputation DLL written within the last day was loaded by a trusted (high reputation) EXE whose '
                                              'parent is also trusted.',
                                      'fields': ['technique_value = path of the sideloaded DLL',
                                                 'process_name / process_path = the trusted EXE that loaded it',
                                                 'event_data dll_path / exe_path = DLL and EXE paths',
                                                 'event_data dll_dropper_path = process that wrote the DLL'],
                                      'generic': False,
                                      'match': 'technique_value',
                                      'narrow': ["json_extract_scalar(event_data,'$.dll_dropper_path') like '%oracle.exe'",
                                                 'technique_value or process_path under a user-writable folder (Public, Temp)'],
                                      'trigger': 'FileSyncSection DLL load where the EXE and its parent are high rep, the DLL is low/unknown/PUA and '
                                                 'under a day old, not an installer; 1/day per process+DLL (t_detect_evade.lua:294).',
                                      'why': ''},
 'dll_sideloading_known_target': {'desc': 'A known abused DLL name was loaded by the EXE it is known to be sideloaded into, such as mpclient.dll '
                                          'into mpcmdrun.exe.',
                                  'fields': ['technique_value = full path of the DLL',
                                             'process_name / process_path = the EXE that loaded it',
                                             'event_data dll_path / exe_path = DLL and EXE paths',
                                             'file_path = DLL path (probably)'],
                                  'generic': False,
                                  'match': 'technique_value',
                                  'narrow': ["DLL path outside the EXE's normal install folder"],
                                  'trigger': 'FileSyncSection DLL load matching a hard-coded DLL-name and process-name pair list (about 20 entries), '
                                             '1/day per spid+DLL path (t_detect_evade.lua:119).',
                                  'why': ''},
 'etw_file_name_delete': {'desc': 'Process deleted a file (kernel file-name-delete ETW), reported at the 1st, 2nd and every 10th delete per process.',
                          'fields': ['technique_value = path of the file deleted',
                                     'event_data = deleted_file, total_files_deleted, risk_case (System/HighRisk/LowRep/RecentlyWritten/Lolbin etc), '
                                     'associated_paths (up to 10)',
                                     'process_name = deleting process',
                                     "technique_summary = '<proc> deleted N files.'"],
                          'generic': True,
                          'match': 'technique_value',
                          'narrow': ['event_data risk_case is not null', 'event_data total_files_deleted >= 10', "process_name = 'oracle.exe'"],
                          'trigger': 'Etw_FileNameDelete in monitor mode only (not aggressive mode); skips benign and likely-clean processes '
                                     '(LOLBins exempt); System only for sensitive paths; unclassified processes sampled 1/100 '
                                     '(t_techniques.lua:2964,3007).',
                          'why': 'Fires for deletes by many ordinary processes; sample data is mostly System deleting sensitive paths. Only the '
                                 'risk_case classification narrows it.'},
 'file_c2_tool_ingress': {'desc': 'A process that has an active C2-classified network connection created an executable, archive or script file on '
                                  'disk.',
                          'fields': ['technique_value = full path of the file written',
                                     'file_path = same file; file_sha256 and file_size also filled',
                                     'process_name/process_command_line = the writer process',
                                     'destination_ip/destination_domain_name = the C2 endpoint (from the attached C2 event)',
                                     'event_data.c2_process_writer = who wrote the writer binary (if known)'],
                          'generic': False,
                          'match': 'file_path',
                          'narrow': ["parent_process_name = 'oracle.exe'", "technique_summary like '%over the active C2 channel%'"],
                          'trigger': 't_detect_network.lua:3302 via OnFileClose_WriteIngressC2: writer has an active C2 channel, file is '
                                     'PE/script/archive, and one of 11 risk cases matches (malware/low rep, PowerShell, recent interpreter, '
                                     'sideload, LOLBIN, etc).',
                          'why': ''},
 'file_create_decoded': {'desc': 'A process wrote a file right after reading another file (decode or copy) or within 30 seconds of starting '
                                 '(embedded resource drop).',
                         'fields': ['technique_value = path of the file written',
                                    'event_data.decode_type = read, copy or embedded',
                                    'file_path / file_size = written file (likely)',
                                    'process_name = writer'],
                         'generic': False,
                         'match': 'file_path',
                         'narrow': ["event_data decode_type IN ('read','copy')", "process_name = 'oracle.exe'"],
                         'trigger': 'FileClose_WriteDecode in monitor or aggressive mode, not from an installer; embedded case skips '
                                    'browsers/LOLBins; 1/day per path+process, sampled 1/10 for later release groups (t_detect_evade.lua:3509,3516).',
                         'why': ''},
 'file_dll_hijack': {'desc': 'A process loaded a low-reputation DLL that was recently written by another process; flagged when the DLL, writer or '
                             'loader looks hijack-like.',
                     'fields': ['technique_value = path of the DLL loaded',
                                'process_name = the loading process (e.g. oracle.exe)',
                                'event_data = sus_dll_path, blank_version_info_dll, renamed_dll, sus_writer, dll_writer, dll_rep',
                                'technique_summary = names loader, DLL and writer'],
                     'generic': True,
                     'match': 'file_path',
                     'narrow': ["event_data sus_dll_path / blank_version_info_dll / renamed_dll = 'true'",
                                "event_data sus_writer = 'true'",
                                "event_data interactive_dll_write = 'true'"],
                     'trigger': 'FileSyncSection DLL load of a low-rep DLL, passing one of five cases (bad rep DLL, suspicious path/blank version '
                                'info/renamed, interactive write, suspicious writer, or loader in Program Files/Windows folder); throttled 5 per '
                                'loader per day (t_detect_evade.lua:5230).',
                     'why': 'Case 5 only needs the loader to live in Program Files or Windows, and oracle.exe loads many low-rep app DLLs; the code '
                            'comments call w3wp noisy and keep the technique for DLLs with no suspicious attributes.'},
 'file_exfil_c2_sensitive_read': {'desc': 'A process that Sophos considers to have an active C2 channel read a document, archive or .xor file.',
                                  'fields': ['technique_value = the sensitive file path that was read',
                                             'process_name/process_path = the reading process',
                                             'destination_ip / destination_port = the C2 connection, probably (c2Evt is attached; not verified in '
                                             'sample)',
                                             'file_path = not verified'],
                                  'generic': True,
                                  'match': 'technique_value',
                                  'narrow': ['exclude security products and backup agents by process_path',
                                             "technique_value LIKE '%.zip' or '%.rar' or '%.7z' or '%.xls%' or '%.docx'",
                                             "parent_process_name = 'oracle.exe' or process in Oracle paths"],
                                  'trigger': 'OnFileScanned_C2SensitiveRead (t_detect_exfil.lua:608) after Raise_C2SensitiveFileRead '
                                             '(f_raise.lua:19616) sees a FileOpen of a doc/archive by a non-browser, non-SYSTEM process for which '
                                             'Labs.IsC2Process is true; throttled per process path and file.',
                                  'why': 'The C2 test (Labs.IsC2Process, not read here) is a heuristic; sample hits are legitimate Kaspersky '
                                         'scanning, so the technique alone proves little.'},
 'file_kernel_driver_load_attempt': {'desc': 'SYSTEM loaded a kernel driver into memory that was written to disk within the last 24 hours.',
                                     'fields': ['technique_value = path of the driver that was written (from the write event)',
                                                'process_name / process_path = probably the process that WROTE the driver (the technique is built '
                                                'from the driver write event; the data shows installers and agents here)',
                                                'file_path = driver path (probably)',
                                                'other fields (signature, freshness, writer-name checks) are insight flags; their event_data keys '
                                                'were not verified'],
                                     'generic': False,
                                     'match': 'technique_value',
                                     'narrow': ["process_name or parent_process_name = 'oracle.exe' or the process is in a user-writable folder",
                                                'driver path outside Windows and Program Files'],
                                     'trigger': 'FileSyncSection from the System process for a driver with a write event in the last 24h, not '
                                                'excluded, no load seen for that path in 5 minutes, 1/day per writer+kernel path '
                                                '(t_detect_evade.lua:4436).',
                                     'why': ''},
 'file_kernel_driver_load_success': {'desc': 'SYSTEM loaded a kernel driver into memory that another process wrote to disk within the previous 24 '
                                             'hours.',
                                     'fields': ['technique_value = win32 path of the driver file loaded',
                                                'process_name = System (the loader); the writer process is not in process_* (probably only in '
                                                'technique_summary, not verified)',
                                                'file_path = driver path (likely, from the FileOpen event)',
                                                'event_data = flags such as is_suspicious_driver_writer_users_path (other keys not fully verified)'],
                                     'generic': False,
                                     'match': 'file_path',
                                     'narrow': ["event_data is_suspicious_driver_writer_users_path = 'true'",
                                                'technique_value outside \\windows\\ directories'],
                                     'trigger': 'FileOpen by the System process (spid [4:) of a PE file with read-access mask 1179785, matched to a '
                                                'driver load attempt and a driver write in the last 24h; benign path/writer exclusions and 1/day '
                                                'throttle (t_detect_evade.lua:4645).',
                                     'why': ''},
 'file_kernel_driver_scanned': {'desc': 'A kernel driver written to disk in the last 24 hours was scanned and looked unusual (odd folder or writer, '
                                        'old cert, or unsigned).',
                                'fields': ['file_path = the driver file scanned',
                                           'technique_value = driver path',
                                           'event_data writer_process_path / writer_process_rep = the process that wrote the driver and its '
                                           'reputation',
                                           'event_data is_signed, in_susp_dir, is_driver_writer_in_susp_dir = the anchor flags; driver_sha256_class '
                                           '/ driver_sha256_risk_level = set when the hash is on the monitored driver list'],
                                'generic': True,
                                'match': 'file_path',
                                'narrow': ["json_extract_scalar(event_data,'$.in_susp_dir') = 'true' or is_driver_writer_in_susp_dir = 'true'",
                                           "json_extract_scalar(event_data,'$.driver_sha256_risk_level') is not null",
                                           "json_extract_scalar(event_data,'$.writer_process_path') like '%oracle.exe'"],
                                'trigger': 'FileScanned of a SYS-type file with a driver write in the last 24h, passing exclusions and at least one '
                                           'suspicion anchor (suspicious driver or writer path, cert from before 2015, or unsigned); 1/day per '
                                           'writer+path (t_detect_evade.lua:4158).',
                                'why': 'Windows servicing and vendor installers write drivers to scratch folders; Windows Update helpers '
                                       '(wuaucltcore, dismhost) are the top hits in the data. Old certificates alone are enough to pass the gate.'},
 'file_masquerade_file_extension': {'desc': "A written file's real type (from file scanning) does not match its extension, for example a zip named "
                                            '.dat.',
                                    'fields': ['technique_value = path of the mislabelled file',
                                               'file_path = same (likely)',
                                               'process_name = process that wrote it',
                                               "technique_summary = '<path> has a masqueraded file extension.'"],
                                    'generic': False,
                                    'match': 'file_path',
                                    'narrow': [],
                                    'trigger': 'FileScanned with type classification that conflicts with the extension, writer not likely-clean and '
                                               'not in the per-process allow list; throttled; sampled 1 in 100,000 outside MM/AAC '
                                               '(t_detect_evade.lua:7194).',
                                    'why': ''},
 'file_open_browser_cookies_db': {'desc': 'A non-browser, non-Sophos process opened a Chrome, Edge, Island or Firefox cookies database file.',
                                  'fields': ['technique_value = full path of the process that opened the database',
                                             'file_path = the cookies database opened (probably, from the FileOpen event)',
                                             'technique_summary = names the browser (Chrome, Microsoft Edge or Firefox)',
                                             'process_name / process_command_line = the process that opened the file'],
                                  'generic': False,
                                  'match': 'file_path',
                                  'narrow': ['exclude AV, backup and EDR agents by process_name (msmpeng.exe is the top hit in the data)',
                                             "parent_process_name = 'oracle.exe'"],
                                  'trigger': 'Derived FileOpen on a browser cookies DB by a non-browser process, throttled 1/day per '
                                             'parent+process+file (3/hour in AAC mode) (t_detect_creds.lua:1705).',
                                  'why': ''},
 'file_open_browser_password_db': {'desc': 'A non-browser, non-Sophos process opened a Chrome, Edge or Firefox saved-password database file.',
                                   'fields': ['technique_value = full path of the process that opened the database',
                                              'file_path = the browser password database that was opened (probably, from the FileOpen event)',
                                              "technique_summary = '<process> opened the <Chrome|Microsoft Edge|Firefox> password database.'",
                                              'process_name / process_command_line = the process that opened the file'],
                                   'generic': False,
                                   'match': 'file_path',
                                   'narrow': ['exclude AV, backup and EDR agents by process_name (msmpeng.exe, coreserviceshell.exe and similar '
                                              'appear in the data)',
                                              "parent_process_name = 'oracle.exe'"],
                                   'trigger': 'Derived FileOpen event on a browser password DB by a non-browser process, throttled 1/day per '
                                              'parent+process+file, minus a few Defender/Intune exclusions (t_detect_creds.lua:1523).',
                                   'why': ''},
 'file_ransom_note': {'desc': 'A process wrote a file whose content the scanner flagged as a ransom note; recorded on the 1st, 2nd and every 10th '
                              'note per writer.',
                      'fields': ['technique_value = path of the note written',
                                 'process_name/process_command_line = the writing process',
                                 "json_extract_scalar(event_data,'$.notes_written_by_this_process') = how many notes that process has dropped",
                                 "json_extract_scalar(event_data,'$.associated_paths') = skipped note paths (list)"],
                      'generic': False,
                      'match': 'technique_value',
                      'narrow': ["cast(json_extract_scalar(event_data,'$.notes_written_by_this_process') as int) >= 2 (a single hit is often a false "
                                 'positive: sample is CodeDeploy winagent.exe)'],
                      'trigger': 'OnFileScanned_RansomNote (t_detect.lua:18989) after Raise_RansomNote (f_raise.lua:16409) sees a FileScanned with a '
                                 'CONTEXT/VDL/LABS/RANSNOTE property and a matching recent write.',
                      'why': ''},
 'file_rename_hidden': {'desc': 'A process renamed a file so its new name starts with a dot.',
                        'fields': ['technique_value = new (destination) win32 path',
                                   'event_data = source_path, destination_path, destination_filename',
                                   'process_name = process that renamed it'],
                        'generic': False,
                        'match': 'technique_value',
                        'narrow': [],
                        'trigger': 'FileRename of a non-directory to a dot-prefixed name by a non-benign, non-Sophos process; 1/day per spid+path, '
                                   '5/day per spid, sampled 1/100 outside monitor mode (t_techniques.lua:2225).',
                        'why': ''},
 'file_scan': {'desc': 'A file the endpoint scanned was flagged by one or more VDL runtime-technique identities. This records evidence, not a '
                       'detection.',
               'fields': ['technique_value = path of the scanned file',
                          "json_extract_scalar(event_data,'$.identities') = array of VDL identity names such as GENE/IRONPYTH-A",
                          "json_extract_scalar(event_data,'$.associated_evidence') = array of 'description (identity - technique)' strings",
                          'file_path/file_sha256 = scanned file (sha also in event_data.file_sha256)'],
               'generic': True,
               'match': 'technique_value',
               'narrow': ['filter on a specific identity name inside event_data identities',
                          "process_name = 'oracle.exe' or file_path in web roots",
                          "exclude process_name = 'system'"],
               'trigger': 'RecordTechnique_Static.OnFileScanned (t_techniques.lua:272, legacy path line 60) when the scan returns '
                          'labs.runtimeTechniques, once per day per file path and sha256.',
               'why': 'Identities of this kind are intentionally broad evidence markers (for example any IronPython or embedded-payload file), so '
                      'many benign files match.'},
 'file_scan_detection': {'desc': 'A file scan matched a VDL detection identity (G/MitreTTP-B), which also raises a detection, not only runtime '
                                 'evidence.',
                         'fields': ['technique_value = path of the scanned file',
                                    "json_extract_scalar(event_data,'$.associated_evidence') = array of 'description (identity - technique)'; the "
                                    'identity (for example TTP/1124-A) is inside the string',
                                    'file_path = scanned file',
                                    'technique_summary = which process created, accessed or loaded it and the feature list'],
                         'generic': False,
                         'match': 'event_data',
                         'narrow': ["technique_type = 'file_scan_detection' separates detections from file_scan evidence",
                                    "json_extract_scalar(event_data,'$.associated_evidence') LIKE '%TTP/1124-A%' for one identity"],
                         'trigger': 'ReportDetection_Static.OnFileScanned (t_detect.lua:566) via _ReportVdlDetection when labs.staticTTPDetections '
                                    'is set; one record per file per day; skipped when the detection phase is COUNT.',
                         'why': ''},
 'file_scan_html_smuggling': {'desc': "A file was downloaded from a URL ending in '/' (not a file name), which can mean the file was built in the "
                                      'browser (HTML smuggling).',
                              'fields': ['technique_value = win32 path of the downloaded file',
                                         'file_path = same (likely)',
                                         'file_download_url = source URL (flattened from downloadUrl if present; not verified)',
                                         'event_data = file_type, domain_rep'],
                              'generic': False,
                              'match': 'file_path',
                              'narrow': ['process_name is normally a browser; oracle.exe would be unusual'],
                              'trigger': "IOfficeAVScanRequest where URL ends in '/', domain not on the noise list and not high-rep, joined with its "
                                         'FileScanned result (t_detect_evade.lua:6235).',
                              'why': ''},
 'file_script_execution': {'desc': 'An interpreter opened a script file to run it (bat/cmd by cmd.exe, ps1 by PowerShell, js/vbs by wscript/cscript, '
                                   'proj by msbuild).',
                           'fields': ['technique_value = win32 path of the script',
                                      'file_path = same script path',
                                      'process_name / process_command_line = the interpreter and its command line',
                                      'event_data = writer_process_path, writer_process_command_line (only if the script was created in the last 5 '
                                      'minutes)'],
                           'generic': True,
                           'match': 'file_path',
                           'narrow': ['event_data writer_process_path present (script recently created)', "parent_process_name = 'oracle.exe'"],
                           'trigger': 'FileOpen read of a non-empty script with matching extension by the expected interpreter; capped by 1/day per '
                                      'cmdline+path, 5/day per process+path, 5/day per spid (t_techniques.lua:914).',
                           'why': 'Any script file run by its normal interpreter; sample data is dominated by RMM agents running PowerShell '
                                  'scripts.'},
 'file_suspicious_kernel_driver_write': {'desc': 'A process wrote a driver file to disk that the driver list classes as vulnerable, malicious or '
                                                 'otherwise risky.',
                                         'fields': ['technique_value = win32 path of the driver written',
                                                    'process_name / process_path = the process that wrote the driver (likely; not verified)',
                                                    "technique_summary = '<writer> wrote <file>, a <class> driver, to disk.'",
                                                    'event_data keys: driver_sha256_class, driver_sha256_risk_level, is_signed, in_susp_dir, '
                                                    'writer_process_rep'],
                                         'generic': False,
                                         'match': 'file_path',
                                         'narrow': ["json_extract_scalar(event_data,'$.driver_sha256_risk_level') at the high end",
                                                    "json_extract_scalar(event_data,'$.in_susp_dir') = 'true'"],
                                         'trigger': 'FileScanned of a written driver whose sha256 has a driver-list class and risk level; throttled '
                                                    '1/day per writer name and path (t_detect_evade.lua:4834).',
                                         'why': ''},
 'file_unsecured_cred_read': {'desc': 'A low-reputation or script-engine process opened for read a file that may hold credentials (SSH keys, '
                                      'AWS/Azure credential files and similar named files).',
                              'fields': ['technique_value = path of the credential file',
                                         'file_path = same path',
                                         'process_name / process_command_line = reader process',
                                         "event_data.risk_case = 'LowRep' or 'ScriptEng'"],
                              'generic': False,
                              'match': 'file_path',
                              'narrow': ["parent_process_name = 'oracle.exe'"],
                              'trigger': 't_techniques.lua:3302 and :3312 in OnFileOpen_Read: Monitor Mode only (not AAC, XDR on); filename or path '
                                         'in credential list; reported only when process risk case is LowRep or ScriptEng; throttled per spid+path.',
                              'why': ''},
 'file_volume_shadow_copy_registry_hive_theft': {'desc': 'A process opened the SYSTEM, SAM or SECURITY registry hive file through a volume shadow '
                                                         'copy path (\\Device\\HarddiskVolumeShadowCopy...).',
                                                 'fields': ['technique_value = shadow-copy path of the hive',
                                                            'file_path = same path (the file name is SAM, SYSTEM or SECURITY)',
                                                            'process_name / process_command_line = process that opened the hive',
                                                            'parent_process_name = its parent'],
                                                 'generic': False,
                                                 'match': 'file_path',
                                                 'narrow': ['exclude backup agents (srtasks.exe, backup client processes seen in sample data)',
                                                            "parent_process_name = 'oracle.exe'"],
                                                 'trigger': 't_detect_creds.lua:2206 in OnFileScanned (originalType FileOpen): file is a REGF '
                                                            'registry hive named SYSTEM/SAM/SECURITY under a HarddiskVolumeShadowCopy path; once per '
                                                            'parent+process+hive per day.',
                                                 'why': ''},
 'file_write_archive': {'desc': 'A process opened for write a file with an archive extension (.001 .7z .arj .cab .gz .lz .rar .tar .xz .zip).',
                        'fields': ['technique_value = full path of the archive',
                                   'file_path = same path',
                                   'process_name / process_command_line = process writing the archive',
                                   'technique_summary = notes if sensitive files were read beforehand (AAC only)'],
                        'generic': True,
                        'match': 'file_path',
                        'narrow': ["parent_process_name = 'oracle.exe'",
                                   'file_path in temp, inetpub or other staging folders',
                                   "process_name in ('powershell.exe','cmd.exe','7z.exe','rar.exe')"],
                        'trigger': 't_detect.lua:3192 in OnFileOpen_WriteArchive: any non-installer, non-system process writing those extensions; '
                                   'Windows servicing paths excluded; once per process+path per day and 10 per spid per hour.',
                        'why': 'Any process writing a .zip/.cab/.gz etc counts; Windows servicing, updaters and backups produce tens of thousands of '
                               'hits.'},
 'file_write_archive_lib': {'desc': 'A non-archive-tool process created a file whose scanned content type is an archive format, i.e. an archive made '
                                    'via a library rather than a tool.',
                            'fields': ['technique_value = path of the created archive file',
                                       'file_path = same; file_sha256 may be filled from the scan',
                                       'process_name / process_command_line = process that created it',
                                       'event_data.associated_paths = sensitive files read earlier (AAC only)'],
                            'generic': False,
                            'match': 'file_path',
                            'narrow': ["parent_process_name = 'oracle.exe'",
                                       'file extension is not a normal archive extension (content differs from name)'],
                            'trigger': "t_detect.lua:3305 in OnFileScanned: scanned file has an archive TFT classification; process not 'likely "
                                       "clean' and not an archive tool; recorded only in AAC or Monitor Mode; throttled per path+spid per hour.",
                            'why': ''},
 'file_write_local_data_staging': {'desc': 'A suspicious process wrote an archive, or 3/10/20/30 documents, of 10 KB+ into a staging folder within 5 '
                                           'minutes.',
                                   'fields': ['technique_value = path of the file written',
                                              'file_path = same file; file_size filled',
                                              'event_data.files_accessed = up to 10 staged file paths (document case)',
                                              'event_data.file_count = number of files staged'],
                                   'generic': False,
                                   'match': 'file_path',
                                   'narrow': ["parent_process_name = 'oracle.exe'"],
                                   'trigger': 't_techniques.lua:1810, 1813, 1822 in OnFileClose_Write: Monitor Mode only; non-PE file with '
                                              'document/archive extension in temp, public, downloads, appdata, programdata paths; writer is low rep, '
                                              'cmd/powershell or script-launched.',
                                   'why': ''},
 'filesync_masquerade_library_load': {'desc': 'A process loaded a library whose file extension is not a normal module extension (for example .txt or '
                                              '.dat loaded as a DLL).',
                                      'fields': ['technique_value = path of the loaded library',
                                                 'file_path = same (likely)',
                                                 'process_name = the loading process'],
                                      'generic': False,
                                      'match': 'file_path',
                                      'narrow': [],
                                      'trigger': 'FileSyncSection with extension not in valid-module list (and not valid for that process), loader '
                                                 'not likely-clean; throttled 1/hour per spid+path and 5 per spid+ext; sampled 1 in a million '
                                                 'outside MM/AAC (t_detect_evade.lua:7112).',
                                      'why': ''},
 'headless_conhost_execution': {'desc': 'A process was started by a headless conhost.exe, a trick to hide the real parent process.',
                                'fields': ['technique_value = command line of the process the headless conhost started',
                                           'process_name / process_command_line = that started process',
                                           'parent_process_name = conhost.exe',
                                           'technique_summary says the process was executed by a headless conhost'],
                                'generic': False,
                                'match': 'process_command_line',
                                'narrow': [],
                                'trigger': "ProcessCreate whose context shows it was launched via 'conhost.exe --headless' (VIACONHOSTHL); 1/day per "
                                           'command line (t_detect_evade.lua:2101).',
                                'why': ''},
 'inject_remote_thread': {'desc': 'A process created a remote thread in another process (thread injection).',
                          'fields': ['technique_value = path of the target (injected) process',
                                     'process_name / process_path = injecting (source) process',
                                     'target_process_name / target_process_command_line = injected process',
                                     'event_data = target_process_runtime_seconds, fork_and_run_injection, target_process_integrity, '
                                     'target_process_service'],
                          'generic': True,
                          'match': 'target_process_name',
                          'narrow': ["event_data fork_and_run_injection = 'true'",
                                     "event_data target_process_high_rep = 'true'",
                                     "process_name = 'oracle.exe'"],
                          'trigger': 'OnThreadInject for non-benign events; skips legit-type system processes, browsers and technique exclusions '
                                     'unless the source is high-risk; throttled 1/hour per src-dst pair and 5/day per src/dst path '
                                     '(t_detect_evade.lua:1547).',
                          'why': 'Many software products inject threads for ordinary reasons; the handler only removes known-clean sources, so '
                                 'seeing it proves little (sample is mostly VM tools and similar).'},
 'kerberostgs_machine_pkinit_authentication_success': {'desc': 'A service ticket (TGS) was issued for a machine account from a non-loopback IP right '
                                                               'after a successful PKINIT TGT for that account and IP.',
                                                       'fields': ['technique_value = machine account (ServiceName)',
                                                                  'event_data.source_ip = client IP',
                                                                  'event_data.cert_issuer_name / cert_serial_number / cert_thumbprint = certificate '
                                                                  'from the earlier TGT'],
                                                       'generic': False,
                                                       'match': 'technique_value',
                                                       'narrow': [],
                                                       'trigger': 't_techniques.lua:1040 in OnKerberosTgsRequested: ServiceName ends with $, status '
                                                                  '0, and a cached successful PKINIT TGT for the same account+IP; once per '
                                                                  'account+IP per day.',
                                                       'why': ''},
 'kerberostgt_machine_pkinit_authentication_attempt': {'desc': 'A Kerberos TGT request (seen on a domain controller) for a machine account ending in '
                                                               '$ used certificate (PKINIT) pre-authentication from a non-loopback IP.',
                                                       'fields': ['technique_value = machine account name',
                                                                  'event_data.source_ip = client IP (source_ip column probably not filled; not '
                                                                  'verified)',
                                                                  'event_data.cert_issuer_name / cert_serial_number / cert_thumbprint = certificate '
                                                                  'used',
                                                                  'event_data.status = Kerberos status code (0 = success)'],
                                                       'generic': False,
                                                       'match': 'technique_value',
                                                       'narrow': ["json_extract_scalar(event_data,'$.status') = '0'"],
                                                       'trigger': 't_techniques.lua:976 in OnKerberosTgtRequested: ServiceName krbtgt, '
                                                                  'TargetUserName ends with $, PreAuthType 16 with cert issuer/serial/thumbprint '
                                                                  'present; once per account+IP+status per day.',
                                                       'why': ''},
 'ldapsearch_asreproasting_ldap_filter': {'desc': 'A process ran an LDAP search for accounts with DONT_REQUIRE_PREAUTH (userAccountControl bit '
                                                  '4194304), an AS-REP roasting precursor.',
                                          'fields': ['technique_value = the LDAP search filter',
                                                     'process_name / process_command_line = process that issued the query',
                                                     'parent_process_name = its parent'],
                                          'generic': False,
                                          'match': 'technique_value',
                                          'narrow': ["parent_process_name = 'oracle.exe'"],
                                          'trigger': 't_detect_discovery.lua:921 in OnLdapSearch_Domain: SearchFilter matches the '
                                                     'userAccountControl:1.2.840.113556.1.4.803:=4194304 clause; once per DN+filter per day.',
                                          'why': ''},
 'ldapsearch_certificate_template_enumeration': {'desc': 'A process ran an LDAP search for ADCS certificate templates (objectCategory or objectclass '
                                                         'pKICertificateTemplate).',
                                                 'fields': ['technique_value = the LDAP search filter text',
                                                            'process_name / process_command_line = process that issued the LDAP search',
                                                            'parent_process_name = its parent',
                                                            "technique_summary = '<process> enumerated ADCS certificate templates via LDAP.'"],
                                                 'generic': False,
                                                 'match': 'technique_value',
                                                 'narrow': ['process_name not in certutil.exe and known inventory tools, or parent_process_name = '
                                                            "'oracle.exe'"],
                                                 'trigger': 'LdapSearch_Domain ETW event whose SearchFilter matches pKICertificateTemplate; certutil '
                                                            "must also have 'template' or 'cainfo' in its command line; some benign processes "
                                                            'excluded (t_detect_discovery.lua:932).',
                                                 'why': ''},
 'ldapsearch_kerberoasting_ldap_filter': {'desc': 'A process ran an LDAP search whose filter is (servicePrincipalName=*), listing every account with '
                                                  'an SPN (Kerberoasting precursor).',
                                          'fields': ['technique_value = the LDAP search filter',
                                                     'process_name / process_command_line = process that issued the query',
                                                     'parent_process_name = its parent'],
                                          'generic': False,
                                          'match': 'technique_value',
                                          'narrow': ["parent_process_name = 'oracle.exe'"],
                                          'trigger': 't_detect_discovery.lua:866 in OnLdapSearch_Domain: SearchFilter matches '
                                                     '(servicePrincipalName=*) (REPORT-phase filter); once per DN+filter per day.',
                                          'why': ''},
 'named_pipe_access': {'desc': 'A process opened a client handle to a named pipe and was judged suspicious (recently written low-rep exe, proxy '
                               'execution, script engine, or compromised process).',
                       'fields': ['technique_value = the pipe name (\\\\.\\pipe\\...)',
                                  "json_extract_scalar(event_data,'$.pipe_name') = same pipe name",
                                  'event_data is_scripting_engine / is_proxy_execution / is_recently_written / is_process_compromised / '
                                  "is_fresh_execution / is_suspicious_pipe = 'true'/'false' case flags",
                                  'process_name/process_command_line = the process that opened the pipe'],
                       'generic': False,
                       'match': 'technique_value',
                       'narrow': ["json_extract_scalar(event_data,'$.is_process_compromised') = 'true' or is_recently_written = 'true' or "
                                  "is_scripting_engine = 'true'",
                                  'oracle.exe appears in sample data for its own app-pool pipe; which case fired was not verified, so check the flags '
                                  'before trusting it'],
                       'trigger': 'OnDeviceHandleOpen (t_techniques.lua:1557) for pipeClient opens when the process is not likely clean and matches '
                                  'one of four suspicious cases, with per-process and per-cmdline hourly throttles. The t_detect.lua:14116 copy is '
                                  'AAC only.',
                       'why': ''},
 'network_bytes_exfil': {'desc': 'A process sent much more data than it received (10 to 1 or more) to one remote IP, reported at cumulative size '
                                 'thresholds.',
                         'fields': ['technique_value = the remote IP',
                                    "json_extract_scalar(event_data,'$.bytes_sent_mb') = megabytes sent",
                                    "json_extract_scalar(event_data,'$.bytes_received_mb') = megabytes received",
                                    'destination_ip = not verified (the summary event type is not flattened; use technique_value)'],
                         'generic': True,
                         'match': 'technique_value',
                         'narrow': ['process_name NOT IN known agents (WindowsAzureGuestAgent.exe, WaAppAgent.exe)',
                                    "cast(json_extract_scalar(event_data,'$.bytes_sent_mb') as double) above a size you care about",
                                    'process_path in user-writable or Oracle paths'],
                         'trigger': 'OnIpConnectSummary_BytesExfil (t_detect_exfil.lua:240) records any raised summary with outbound bytes >= 10 KB '
                                    '(1 KB in AAC) and out/in ratio >= 10, throttled daily per cmdline, IP and size band.',
                         'why': 'Any uploader, backup, telemetry or cloud agent sending large one-way traffic matches; sample is dominated by Azure '
                                'guest agents. Little gating beyond volume and ratio.'},
 'network_c2_beacon': {'desc': 'A process made repeated, regular outbound connections to the same remote IP and port (beacon-like check-ins).',
                       'fields': ["technique_value = 'remoteIp:port' of the beacon target",
                                  'destination_ip / destination_port / destination_domain_name = beacon target',
                                  'event_data.event_count, avg_interval, jitter, total_duration = beacon statistics',
                                  'event_data.bytes_in/bytes_out (only when the session was established)'],
                       'generic': False,
                       'match': 'destination_ip',
                       'narrow': ["parent_process_name = 'oracle.exe'", "low jitter: json_extract_scalar(event_data,'$.jitter') < 0.3"],
                       'trigger': 't_detect_network.lua:321 inside OnIpConnect_C2 (recorded near t_detect_network.lua:975): C2-beacon derived event, '
                                  'skipped if the process looks clean; Program Files paths skipped unless high-risk branch or AAC; hourly/daily '
                                  'throttles.',
                       'why': ''},
 'network_c2_open_socket': {'desc': 'A process kept an outbound TCP socket open with data flowing over more than one update, the shape of an '
                                    'interactive C2 channel.',
                            'fields': ['technique_value = remote IP',
                                       'destination_ip / destination_port / destination_domain_name = remote endpoint',
                                       'process_command_line = the connecting process',
                                       'event_data.bytes_in, bytes_out, total_duration, entropy_in/out = session size and duration'],
                            'generic': True,
                            'match': 'destination_ip',
                            'narrow': ["parent_process_name = 'oracle.exe'", 'destination_ip is public and not a known vendor'],
                            'trigger': 't_detect_network.lua:1558 in OnIpConnectUpdate_C2 (raised in f_raise.lua ~11990): second data update on a '
                                       'suspected C2 socket; browsers excluded in GA; one record per cmdline+remote IP per day.',
                            'why': 'Any long-lived two-way connection with modest byte counts (RMM agents, TeamViewer, app servers) qualifies; the '
                                   'handler does not check for malicious intent.'},
 'network_fresh_ip': {'desc': 'A process made a TCP connection to an IP address (and possibly domain) that this device first saw less than one hour '
                              'ago.',
                      'fields': ['technique_value = remote IP',
                                 'destination_ip / destination_port / destination_domain_name = the fresh server',
                                 'event_data.fresh_process, fresh_domain, ip_age_seconds, ip_count, domain_age_seconds = freshness context',
                                 'process_command_line = the connecting process'],
                      'generic': True,
                      'match': 'destination_ip',
                      'narrow': ["parent_process_name = 'oracle.exe'",
                                 "json_extract_scalar(event_data,'$.fresh_process') = 'true'",
                                 "process_name in ('powershell.exe','cmd.exe','curl.exe','certutil.exe')"],
                      'trigger': 't_detect_network.lua:1794 in OnIpConnect_Fresh2: TCP, IP age under 1 hour, not excluded domain/CDN, browsers and '
                                 'legit-typed processes excluded unless high-risk; throttled per path+IP per day and 50 per process per day.',
                      'why': 'Any process contacting a never-before-seen IP qualifies; most hits are ordinary software reaching new servers.'},
 'network_nonlsass_kerberos_connection': {'desc': 'A process other than LSASS made an outbound connection with data both ways to a private IP on '
                                                  'port 88 (Kerberos).',
                                          'fields': ['technique_value = IP of the Kerberos server (domain controller) contacted',
                                                     'destination_ip / destination_port = same IP and 88',
                                                     'process_name / process_command_line = the non-LSASS process making the connection',
                                                     'parent_process_name = its parent'],
                                          'generic': False,
                                          'match': 'destination_ip',
                                          'narrow': ["exclude process_command_line containing 'KPSSVC' (the KDC proxy service is the top hit in the "
                                                     'data)',
                                                     "process_name = 'oracle.exe' or an unexpected binary"],
                                          'trigger': 'Outbound IpConnectComplete to port 88 on a private IP with bytes in and out, not from lsass, '
                                                     'once per spid+IP per 30 min and 1/day per parent+process+IP+port (t_detect_creds.lua:1942).',
                                          'why': ''},
 'network_port_scan': {'desc': 'One remote IP made zero-byte inbound connections to at least 5 different local ports within a minute, which looks '
                               'like it scanned this host.',
                       'fields': ['technique_value = IP address of the host doing the scan',
                                  'event_data scanned_ports = list of local ports probed',
                                  "process_name = the process owning the probed port (can be 'system' or a listener like httpd.exe)",
                                  'source_ip / destination_ip = scanner and this host (from IpConnectComplete, inbound)'],
                       'generic': False,
                       'match': 'technique_value',
                       'narrow': ['technique_value is not a known vulnerability scanner or monitoring host'],
                       'trigger': 'Raise_PortScan1: 5 inbound IpConnectComplete events with 0 bytes from one remote IP to distinct local ports '
                                  'inside 60 seconds (source port 1024 or higher); 1/day per IP (t_techniques.lua:887).',
                       'why': ''},
 'network_port_scan_nmap': {'desc': 'The IPS saw a SYN port scan (signature 2306114) against this host, attributed to the System process.',
                            'fields': ['technique_value = IP address of the scanning host (IPS detectionRemoteAddress)',
                                       'event_data ips_rule_id / ips_detection_message = the signature',
                                       "process_name = 'system' (inbound only)",
                                       'source_ip / destination_ip = probably scanner and this host (not verified)'],
                            'generic': False,
                            'match': 'technique_value',
                            'narrow': ['technique_value is not an authorised scanner'],
                            'trigger': 'IPS signature 2306114 matched; kept only when the flow is inbound (process is System), max 20/hour per spid, '
                                       '1/hour per remote address (t_detect.lua:4835, filter at t_detect.lua:5283).',
                            'why': ''},
 'network_responder_hash_disclosure': {'desc': 'The SYSTEM account sent an NTLM-sized SMB exchange to a private IP right after a failed (NXDOMAIN) '
                                               'name lookup and an LLMNR or NetBIOS broadcast.',
                                       'fields': ['technique_value = remote IP that received the suspected NTLM hash',
                                                  'destination_ip / destination_port = remote IP and 445 (from the IpConnectComplete event)',
                                                  'event_data domain_lookup = the host name whose lookup failed',
                                                  "event_data netbios_broadcast / llmnr_broadcast = 'true' or 'false' for which broadcast was seen"],
                                       'generic': False,
                                       'match': 'technique_value',
                                       'narrow': [],
                                       'trigger': 'IpConnectComplete to port 445 by SYSTEM, 800-2000 bytes out, no DNS name, within 1s (5s in AAC) '
                                                  'of an NXDOMAIN lookup, with a recent NetBIOS or LLMNR broadcast; 1/day per remote IP '
                                                  '(t_detect_creds.lua:1270).',
                                       'why': ''},
 'network_responder_llmnr_poisoning': {'desc': 'IPS signature 2310372 saw an LLMNR response on the network; recorded as possible Responder-style '
                                               'LLMNR poisoning.',
                                       'fields': ['technique_value = remote IP address of the responder (IPS detectionRemoteAddress)',
                                                  'event_data ips_rule_id / ips_detection_message = the signature id and message',
                                                  "process_name = the process tied to the flow, or 'system' when none is known",
                                                  'source_ip / destination_ip = probably filled from the Network event (not verified)'],
                                       'generic': True,
                                       'match': 'technique_value',
                                       'narrow': ["json_extract_scalar(event_data,'$.ips_rule_id') = '2310372'",
                                                  'technique_value not in the expected DNS/DC/file-server addresses for the site'],
                                       'trigger': 'IPS signature 2310372 (LLMNR Response) matched, throttled 1/day per process+remote address+sig; '
                                                  'attributed to System if no process is known (t_detect.lua:5144).',
                                       'why': 'Fires on the signature match for any LLMNR response, not on proof of poisoning (legitimate hosts also '
                                              'answer LLMNR); a stricter condition is not verified in the handler.'},
 'network_responder_mdns_poisoning': {'desc': 'IPS signature 2310373 saw an mDNS response on the network; recorded as possible mDNS poisoning by a '
                                              'Responder-style tool.',
                                      'fields': ['technique_value = remote IP address of the responder',
                                                 'event_data ips_rule_id / ips_detection_message = signature id and message',
                                                 "process_name = the process tied to the flow, or 'system' when none is known",
                                                 'source_ip / destination_ip = probably from the Network event (not verified)'],
                                      'generic': True,
                                      'match': 'technique_value',
                                      'narrow': ["json_extract_scalar(event_data,'$.ips_rule_id') = '2310373'",
                                                 'technique_value is a host that should not be answering mDNS (servers, not printers or phones)'],
                                      'trigger': 'IPS signature 2310373 (mDNS Response) matched, throttled 1/day per process+remote address+sig; '
                                                 'attributed to System if no process is known (t_detect.lua:5148).',
                                      'why': 'Fires on the signature match for any mDNS response; printers, phones and other normal devices send '
                                             'these, and no poisoning check is verified.'},
 'network_responder_nbtns_poisoning': {'desc': 'IPS signature 2310374 saw an NBT-NS response on the network; recorded as possible NBT-NS poisoning '
                                               'by a Responder-style tool.',
                                       'fields': ['technique_value = remote IP address of the responder',
                                                  'event_data ips_rule_id / ips_detection_message = signature id and message',
                                                  "process_name = the process tied to the flow, or 'system' when none is known",
                                                  'source_ip / destination_ip = probably from the Network event (not verified)'],
                                       'generic': True,
                                       'match': 'technique_value',
                                       'narrow': ["json_extract_scalar(event_data,'$.ips_rule_id') = '2310374'",
                                                  'technique_value is a host that should not be answering NetBIOS name queries'],
                                       'trigger': 'IPS signature 2310374 (NBT-NS Response) matched, throttled 1/day per process+remote address+sig; '
                                                  'attributed to System if no process is known (t_detect.lua:5152).',
                                       'why': 'Fires on the signature match for any NBT-NS response; ordinary NetBIOS hosts answer these, and no '
                                              'poisoning check is verified.'},
 'network_teamviewer_session': {'desc': 'A TeamViewer service process finished a TCP flow to port 5938 relayed through a *.router.teamviewer.com '
                                        'host, transferring at least 1000 bytes.',
                                'fields': ['technique_value = the router hostname',
                                           'destination_ip / destination_port = TeamViewer relay',
                                           "event_data.session_role = 'source' (controlling) or 'destination' (controlled)",
                                           "event_data.teamviewer_build = 'full' or 'qs'; also bytes_in, bytes_out, session_duration_seconds"],
                                'generic': False,
                                'match': 'technique_value',
                                'narrow': ["json_extract_scalar(event_data,'$.session_role') = 'destination'",
                                           "json_extract_scalar(event_data,'$.teamviewer_build') = 'qs'"],
                                'trigger': 't_techniques.lua:3105 in OnIpConnectComplete: outbound to port 5938, router.teamviewer.com DNS mapping, '
                                           'process is TeamViewer.exe/TeamViewer_Service.exe, 1000+ bytes; once per hour per spid+IP.',
                                'why': ''},
 'phishing_attachment_written': {'desc': 'A process spawned by an email client wrote a file that carries a Zone.Identifier mark, i.e. a saved email '
                                         'attachment.',
                                 'fields': ['technique_value = full path of the saved attachment',
                                            'file_path = same attachment path',
                                            'event_data.file_ext = extension of the attachment',
                                            'process_name = the email client that wrote it'],
                                 'generic': False,
                                 'match': 'file_path',
                                 'narrow': ["json_extract_scalar(event_data,'$.file_ext') in ('exe','js','vbs','hta','ps1','iso','scr','bat')"],
                                 'trigger': 't_detect.lua:23010, on the derived FileClose_WriteEmailAttachment event (f_raise.lua:11315): '
                                            'email-client-context write, non-empty file, plus Zone.Identifier stream; throttled per spid+filename '
                                            'per day.',
                                 'why': ''},
 'process_certutil_download': {'desc': 'certutil.exe was started with a command line matching *urlcache*http*, i.e. downloading a file from a URL.',
                               'fields': ['technique_value = full certutil command line',
                                          'process_command_line = same command line',
                                          'parent_process_name = who launched certutil',
                                          'event_data.root_process_name = top of the process chain (only set when it differs from the process)'],
                               'generic': False,
                               'match': 'process_command_line',
                               'narrow': ["parent_process_name = 'oracle.exe' or json_extract_scalar(event_data,'$.root_process_name') = 'oracle.exe'"],
                               'trigger': 't_detect.lua:4191 in ReportDetection_classify2.OnProcessCreate: process (origFilename or name) is '
                                          'certutil.exe and cmdline matches *urlcache*http*; throttled once per parent+cmdline per day.',
                               'why': ''},
 'process_clear_event_logs': {'desc': 'wevtutil cl or clear-log, or PowerShell Clear-EventLog, was run (directly or through cmd.exe) to clear '
                                      'Windows event logs.',
                              'fields': ['technique_value = full command line',
                                         'process_command_line = same (process is wevtutil, powershell or cmd)',
                                         'parent_process_name = what launched it',
                                         "technique_summary = '<parent> cleared Windows event logs using <process>.'"],
                              'generic': False,
                              'match': 'process_command_line',
                              'narrow': ['log name System, Security, Application or Setup in the command line',
                                         "parent_process_name = 'oracle.exe'; benign admin backup-then-clear scripts also exist"],
                              'trigger': "Derived ProcessCreate_IndicatorRem raised for wevtutil ' cl ' / 'clear-log', powershell 'clear-eventlog', "
                                         'or cmd wrapping wevtutil; throttled 1/hour per parent+cmdline (t_detect_evade.lua:3225, raise rules at '
                                         'f_raise.lua:2200-2205).',
                              'why': ''},
 'process_compile_after_delivery': {'desc': 'csc.exe was run to compile C# source into an executable.',
                                    'fields': ['technique_value = full csc.exe command line',
                                               'process_name = csc.exe',
                                               'process_command_line = same',
                                               'parent_process_name = launcher (oracle.exe, cmd.exe...)'],
                                    'generic': False,
                                    'match': 'process_command_line',
                                    'narrow': ["parent_process_name = 'oracle.exe'"],
                                    'trigger': 'classify2 ProcessCreate of csc.exe with command line matching */out:*.exe*.cs*; excluded for '
                                               'shimgen.exe parent and one cmd.exe pattern; 1/day per parent+cmdline (t_detect.lua:3548).',
                                    'why': ''},
 'process_creation_wmi_client': {'desc': "wmic.exe was started with a command line matching 'process call create', which makes WMI start a new "
                                         'process.',
                                 'fields': ['technique_value = the full wmic command line',
                                            'process_name = wmic.exe (the process itself, per sample)',
                                            'parent_process_name = what launched wmic.exe',
                                            'process_command_line = same as technique_value'],
                                 'generic': False,
                                 'match': 'process_command_line',
                                 'narrow': ["parent_process_name = 'oracle.exe' or parent in (cmd.exe, powershell.exe)",
                                            "process_command_line LIKE '%process call create%'"],
                                 'trigger': 'classify2 OnProcessCreate (t_detect.lua:4008) matches wmic.exe cmdline against *process*call*create*, '
                                            'once per day per parent plus cmdline.',
                                 'why': ''},
 'process_domain_trust_discovery': {'desc': "nltest.exe was run with domain_trusts, all_trusts or trusted_domains to list the domain's trust "
                                            'relationships.',
                                    'fields': ['technique_value = full nltest command line',
                                               'process_command_line = same (process is nltest.exe)',
                                               'parent_process_name = what launched nltest',
                                               'target_process_name = probably the root process when it differs (event_data root_process_name also '
                                               'holds it)'],
                                    'generic': False,
                                    'match': 'process_command_line',
                                    'narrow': ["json_extract_scalar(event_data,'$.root_process_name') = 'oracle.exe'"],
                                    'trigger': 'classify2 match on nltest.exe (original name nltestrk.exe) command line containing domain_trusts, '
                                               'all_trusts or trusted_domains; 1/day per parent+cmdline (t_detect.lua:3603).',
                                    'why': ''},
 'process_download_ingress': {'desc': 'A download tool or PowerShell downloader was started with a public (non-private, non-localhost) URL on its '
                                      'command line.',
                              'fields': ['technique_value = full command line',
                                         'file_download_url = the last URL found in the command line',
                                         'event_data.domain / event_data.remoteIp = host extracted from the URL',
                                         'event_data.normalised_cmdline = decoded cmdline for encoded PowerShell'],
                              'generic': True,
                              'match': 'technique_value',
                              'narrow': ["parent_process_name = 'oracle.exe'",
                                         "process_name in ('powershell.exe','curl.exe','certutil.exe','bitsadmin.exe')",
                                         'file_download_url not on known vendor hosts'],
                              'trigger': 't_techniques.lua:799 on ProcessCreate_Download (certutil -urlcache, certreq -post, bitsadmin /transfer, '
                                         'wget, curl, msiexec http, finger @) or ProcessCreate_PSDL; needs a URL with a public host; throttled per '
                                         'cmdline per day.',
                              'why': 'Any curl/wget/certutil/bitsadmin or PowerShell download one-liner with an external URL qualifies, which is '
                                     'also routine admin and update activity.'},
 'process_driver_abuse_command_line': {'desc': 'A command line that turns off driver protections or creates a kernel driver service, run by reg.exe, '
                                               'sc.exe or bcdedit.exe.',
                                       'fields': ['technique_value = full command line',
                                                  'process_name = reg.exe, sc.exe or bcdedit.exe (the spawned process)',
                                                  'process_command_line = same command line',
                                                  'parent_process_name = what ran it (oracle.exe or cmd.exe)'],
                                       'generic': False,
                                       'match': 'process_command_line',
                                       'narrow': ["parent_process_name = 'oracle.exe'"],
                                       'trigger': 'ProcessCreate of reg.exe/sc.exe/bcdedit.exe whose command line matches one of five patterns: '
                                                  'VulnerableDriverBlocklistEnable=0, HVCI enabled=0, sc create ... kernel, bcdedit testsigning on, '
                                                  'bcdedit nointegritychecks on (t_detect.lua:3822,3846,3903,3944,3972).',
                                       'why': ''},
 'process_gpresult_group_policy_discovery': {'desc': 'gpresult.exe was run with a report flag (/r, /v, /z, /x or /h) to read applied Group Policy.',
                                             'fields': ['technique_value = full gpresult command line',
                                                        'process_command_line = same',
                                                        'parent_process_name = what launched gpresult',
                                                        'technique_summary starts with the root or parent process name'],
                                             'generic': True,
                                             'match': 'process_command_line',
                                             'narrow': ["parent_process_name in ('oracle.exe','cmd.exe','powershell.exe')",
                                                        "json_extract_scalar(event_data,'$.root_process_name') = 'oracle.exe'"],
                                             'trigger': 'classify2 match on gpresult (original name gprslt.exe) command line containing any of /r /v '
                                                        '/z /x /h (or dash forms); 1/day per parent+cmdline (t_detect.lua:4275).',
                                             'why': 'Admins, helpdesk and support tools run gpresult routinely (support tools sducli.exe and '
                                                    'sdugui.exe appear in the data); no suspicion check beyond the flags.'},
 'process_impair_tools': {'desc': 'A command that stops a service or disables security tooling: sc.exe stop, fltmc unload, MpCmdRun '
                                  'removedefinitions, or wmic uninstall of a security product.',
                          'fields': ['technique_value = full command line of the tool',
                                     'process_name = sc.exe, fltmc.exe, mpcmdrun.exe or wmic.exe (tells you which branch)',
                                     "technique_summary = '<root or parent process> executed <tool> to ...' (stop a service, unload a filter driver, "
                                     'remove virus definitions, uninstall a security product)',
                                     'event_data root_process_name = originating root process when different from the parent'],
                          'generic': True,
                          'match': 'process_command_line',
                          'narrow': ["process_name in ('fltmc.exe','mpcmdrun.exe','wmic.exe'), or sc.exe with a security or backup service name in "
                                     'the command line',
                                     "parent_process_name = 'oracle.exe' or json_extract_scalar(event_data,'$.root_process_name') = 'oracle.exe'"],
                          'trigger': "Several classify2 entries share this id: sc.exe with 'stop' anywhere (t_detect.lua:3873), fltmc 'unload' "
                                     "(3518), MpCmdRun 'removedefinitions...all' (3594), wmic security-product uninstall (4002); 1/day per "
                                     'parent+cmdline.',
                          'why': 'The sc.exe stop branch fires for ANY service stop and is the bulk of the hits (installers, management agents, '
                                 'admin scripts), so the technique alone says little.'},
 'process_info_gather_burst': {'desc': 'Several discovery commands (domain, local, network, account) were run by the same user in a short window; '
                                       'recorded against the root process that started them.',
                               'fields': ['process_name / process_command_line = the ROOT process that spawned the commands (oracle.exe in the data), '
                                          'not the command',
                                          'technique_value = command line of the command that completed the burst',
                                          'event_data associated_commands = list of commands in the burst',
                                          'event_data burst_count / burst_seconds = number of commands and time span; suspicious_command_groups '
                                          'lists flagged types'],
                               'generic': False,
                               'match': 'event_data',
                               'narrow': ["process_name = 'oracle.exe'",
                                          "json_extract_scalar(event_data,'$.burst_count') above a chosen minimum",
                                          'event_data suspicious_command_groups not empty'],
                               'trigger': 'Raise_InfoGrabBurst finds a burst of recon commands (60-minute window, thresholds not verified) and the '
                                          'query phase is silent or higher (t_detect_discovery.lua:651).',
                               'why': ''},
 'process_mmc_execution': {'desc': 'mmc.exe loaded a non-system .msc file and launched a child process.',
                           'fields': ['technique_value = command line of the child process',
                                      'process_name / process_command_line = the child launched by mmc',
                                      'parent_process_name = mmc.exe',
                                      'event_data = msc_file (path of the .msc loaded)'],
                           'generic': False,
                           'match': 'process_command_line',
                           'narrow': [],
                           'trigger': 'ProcessCreate whose parent is mmc.exe, parent command line contains an .msc outside Windows system, '
                                      'Deployment Workbench and DX-Union paths; throttled 1/hour per spid+cmdline (t_detect_evade.lua:5574).',
                           'why': ''},
 'process_mmc_group_policy_mod': {'desc': 'mmc.exe was started with gpme.msc and a /gpobject argument, which opens the Group Policy editor on a GPO.',
                                  'fields': ['technique_value = the mmc.exe command line (names the GPO)',
                                             'process_name = mmc.exe',
                                             'parent_process_name = what launched it'],
                                  'generic': False,
                                  'match': 'process_command_line',
                                  'narrow': ['parent_process_name not explorer.exe (an interactive admin is the benign case)'],
                                  'trigger': 'classify2 OnProcessCreate (t_detect.lua:3578) when the mmc.exe cmdline matches gpme.msc*/gpobject:.',
                                  'why': ''},
 'process_modify_firewall': {'desc': 'powershell.exe or netsh.exe ran a command that adds, deletes or disables firewall rules or profiles.',
                             'fields': ['technique_value = command line (normalised for PowerShell)',
                                        'process_command_line = raw command line',
                                        'process_name = powershell.exe or netsh.exe',
                                        'parent_process_name = what launched it (oracle.exe, cmd.exe, agents)'],
                             'generic': False,
                             'match': 'technique_value',
                             'narrow': ["parent_process_name = 'oracle.exe'", "technique_value LIKE '%state off%' OR '%set-netfirewallprofile%'"],
                             'trigger': 'ProcessCreate_Firewall of powershell/netsh (t_techniques.lua:862, 1 per parent+cmdline per day) or '
                                        'ProcessCreate with command line matching advfirewall state off / add rule / delete rule / '
                                        'New-/Remove-NetFirewallRule (t_detect_evade.lua:6460).',
                             'why': ''},
 'process_net_share_mount': {'desc': "net.exe or net1.exe ran 'net use' with a UNC or backslash path, mapping a network share.",
                             'fields': ['technique_value = the net use command line',
                                        'process_command_line = same command (process is net.exe itself, per sample)',
                                        "json_extract_scalar(event_data,'$.is_dollar_share') = 'true' for c$/admin$ shares",
                                        "json_extract_scalar(event_data,'$.is_password_provided') = 'true' when a password was typed"],
                             'generic': True,
                             'match': 'process_command_line',
                             'narrow': ["json_extract_scalar(event_data,'$.is_dollar_share') = 'true'",
                                        "json_extract_scalar(event_data,'$.is_admin_user') = 'true'",
                                        "parent_process_name = 'oracle.exe' or cmd.exe under oracle.exe"],
                             'trigger': '_classify_net (t_detect.lua:1942) when the cmdline matches use*\\* ; hourly throttle per parent spid and '
                                        'cmdline for net use.',
                             'why': 'Any mapped drive or share connection matches; the command line can include /U:user and password text.'},
 'process_recent_system_write': {'desc': 'A process started whose exe was written within the last hour by a SYSTEM-context writer, in the '
                                         'remote-service-exe execution context at depth 0 (PsExec style).',
                                 'fields': ['technique_value = the new process command line',
                                            'process_name/process_path = the recently written exe',
                                            "json_extract_scalar(event_data,'$.process_rep') = reputation band of the exe",
                                            'parent_process_name = usually services.exe'],
                                 'generic': False,
                                 'match': 'process_command_line',
                                 'narrow': ["json_extract_scalar(event_data,'$.process_rep') = a low band (exact values not verified)",
                                            'exclude RMM/deployment tools (PDQDeployRunner, BTExecService) by process_path; these appear in the '
                                            'sample'],
                                 'trigger': 'OnProcessCreate_viaSystemExe (t_detect_lateral.lua:60) when the VIASYSTEMEXE context is at depth 0 and '
                                            'RECENTEXE shows a write within 1 hour; throttled daily per cmdline and parent. No reputation check '
                                            'despite the table text.',
                                 'why': ''},
 'process_reg_dump': {'desc': 'reg.exe was started with a save or export of HKLM/HKCU SAM, SYSTEM or SECURITY, dumping a credential-bearing registry '
                              'hive.',
                      'fields': ['technique_value = full reg.exe command line',
                                 'process_command_line = same',
                                 'parent_process_name = launcher',
                                 'event_data.root_process_name = top of the chain when different'],
                      'generic': False,
                      'match': 'process_command_line',
                      'narrow': ['process_command_line mentions sam or security (a plain SYSTEM sub-key may be benign)',
                                 "parent_process_name = 'oracle.exe' or json_extract_scalar(event_data,'$.root_process_name') = 'oracle.exe'"],
                      'trigger': 't_detect.lua:3670 in classify2.OnProcessCreate: reg.exe cmdline matches (save|export) '
                                 'hk(cu|lm)\\(sam|system|security); controlset/driver/mounteddevices and Rapid7 cases excluded.',
                      'why': ''},
 'process_reg_query_credentials': {'desc': 'reg.exe was started with a query command whose line contains the word password.',
                                   'fields': ['technique_value = full reg.exe command line',
                                              'process_command_line = same',
                                              'parent_process_name = launcher',
                                              'event_data.root_process_name = top of the chain when different'],
                                   'generic': False,
                                   'match': 'process_command_line',
                                   'narrow': ["parent_process_name = 'oracle.exe' or json_extract_scalar(event_data,'$.root_process_name') = "
                                              "'oracle.exe'"],
                                   'trigger': 't_detect.lua:3725 in classify2.OnProcessCreate: reg.exe cmdline matches query*password; no '
                                              'exclusions; once per parent+cmdline per day.',
                                   'why': ''},
 'process_reg_software_discovery': {'desc': 'reg.exe was run with a query against the HKLM or HKCU SOFTWARE root or the Uninstall key to list '
                                            'installed software.',
                                    'fields': ['technique_value = full reg.exe command line',
                                               'process_command_line = same command line (process is reg.exe itself)',
                                               'parent_process_name = what launched reg.exe',
                                               'technique_summary starts with the root or parent process name'],
                                    'generic': False,
                                    'match': 'process_command_line',
                                    'narrow': ["parent_process_name in ('oracle.exe','cmd.exe','powershell.exe')",
                                               'inventory and RMM scripts also run this; check the parent'],
                                    'trigger': "classify2 command-line match on reg.exe 'query' of HKLM\\SOFTWARE, HKCU\\SOFTWARE or "
                                               '...\\CurrentVersion\\Uninstall; throttled 1/day per parent+cmdline (t_detect.lua:3751 AAC-only broad '
                                               'form, t_detect.lua:3798 anchored form).',
                                    'why': ''},
 'process_run_dialog': {'desc': 'explorer.exe launched a suspicious command typed or pasted in the Run dialog (ClickFix-style).',
                        'fields': ['technique_value = full command line',
                                   'process_name = launched process (e.g. powershell.exe)',
                                   'parent_process_name = explorer.exe',
                                   'process_command_line = same command line'],
                        'generic': False,
                        'match': 'process_command_line',
                        'narrow': ['parent_process_name must be explorer.exe, so a oracle.exe parent cannot produce this'],
                        'trigger': 'ProcessCreate with parent explorer.exe, process in the inclusion list, command line passing the pattern and '
                                   'having more than one argument; 1/hour per cmdline (t_detect_execution.lua:1566).',
                        'why': ''},
 'process_schedtask_create': {'desc': 'schtasks.exe /create was run with a /tr action, creating a scheduled task that runs a command.',
                              'fields': ['technique_value = the schtasks command line',
                                         "json_extract_scalar(event_data,'$.schtask_cmd_exec') = the command the task will run",
                                         'process_name/process_command_line = in sample the process that ran schtasks (its parent); '
                                         'target_process_command_line probably holds schtasks itself (not verified)'],
                              'generic': True,
                              'match': 'technique_value',
                              'narrow': ["json_extract_scalar(event_data,'$.schtask_cmd_exec') LIKE '%\\temp\\%' or '%programdata%' or "
                                         "'%powershell%'",
                                         "parent_process_name = 'oracle.exe' or cmd.exe under oracle.exe"],
                              'trigger': 'OnProcessCreate_TaskCreate (t_detect_persist.lua:1628) on the derived schtasks /create event '
                                         '(f_raise.lua:2250) when /tr parses and the target is not in an exclusion list; hourly per cmdline.',
                              'why': 'Any schtasks /create with /tr records, apart from a short exclusion list; administrators and installers do '
                                     'this routinely.'},
 'process_schedtask_msbuild_exec': {'desc': 'msbuild.exe ran with a scheduled task in its process ancestry (1 to 5 levels up), a way to execute '
                                            'project-file code on a schedule.',
                                    'fields': ['technique_value = the msbuild command line',
                                               'process_name = msbuild.exe',
                                               "json_extract_scalar(event_data,'$.msbuild_project_file') = project file, only when it was recently "
                                               'written'],
                                    'generic': False,
                                    'match': 'technique_value',
                                    'narrow': ["json_extract_scalar(event_data,'$.msbuild_project_file') IS NOT NULL",
                                               'project file path in user-writable or temp folders'],
                                    'trigger': 'OnProcessCreate (t_detect_persist.lua:1030) for msbuild.exe with VIASCHEDTASK context depth 1-5, '
                                               'excluding some build-tool parents, capped hourly per cmdline and 5 per day per parent.',
                                    'why': ''},
 'process_self_launch': {'desc': 'A process with low, unknown, PUA or malware reputation started a new copy of itself.',
                         'fields': ['technique_value = path of the process that was launched',
                                    'process_command_line = command line of the new copy',
                                    'parent_process_name = same binary as process_name',
                                    'event_data self_launching_process_rep / self_launching_process_parent = reputation value and the grandparent '
                                    'path'],
                         'generic': True,
                         'match': 'process_command_line',
                         'narrow': ['process_path in a user-writable or web folder (Public, Temp, inetpub)',
                                    'process_user_sid is the Oracle app pool identity'],
                         'trigger': 'Derived ProcessCreate_SelfLaunch where the child has the same image as its parent and reputation is '
                                    'low/unknown/PUA/malware; 1/hour per parent name+original filename (t_detect_evade.lua:2214).',
                         'why': 'Updaters, installers and unsigned in-house apps routinely relaunch themselves (OneDriveSetup, '
                                'ProductAttributeUpdate in the data); only the reputation limit gates it.'},
 'process_service_token_to_system': {'desc': 'A process running under an Oracle app pool, service, user or local/network service token started a SYSTEM '
                                             'child, a potato-style token escalation.',
                                     'fields': ['technique_value = path of the SYSTEM child process',
                                                'process_name/process_command_line = the parent that held the lower token',
                                                'target_process_command_line = the SYSTEM child command line (probably, from the ProcessCreate '
                                                'event)',
                                                "json_extract_scalar(event_data,'$.parent_token_class') = iis_apppool, service_sid, user, "
                                                'local_service or network_service'],
                                     'generic': False,
                                     'match': 'technique_value',
                                     'narrow': ["json_extract_scalar(event_data,'$.parent_token_class') = 'iis_apppool'",
                                                "process_name = 'oracle.exe'"],
                                     'trigger': 'OnProcessCreate (t_detect_priv.lua:645) when child token is S-1-5-18 and the inherited token is not '
                                                'SYSTEM, excluding svchost.exe parents; max 3 per parent per day.',
                                     'why': ''},
 'process_shadow_copy_deletion': {'desc': 'A command to delete or resize volume shadow copies was run (vssadmin, wmic shadowcopy, or PowerShell '
                                          'Win32_ShadowCopy).',
                                  'fields': ['technique_value = the deletion command line',
                                             'process_name/process_command_line = probably the parent that ran it (derived-event behaviour, not '
                                             'verified)',
                                             'target_process_command_line = probably the vssadmin/wmic command itself (not verified)',
                                             'technique_summary = names the parent and the tool used'],
                                  'generic': False,
                                  'match': 'technique_value',
                                  'narrow': [],
                                  'trigger': 'OnProcessCreate_ShadowDel (t_detect_impact.lua:173) on the derived ShadowDel event raised by '
                                             'f_raise.lua:2176-2184, throttled daily per parent name and cmdline.',
                                  'why': ''},
 'process_shutdown': {'desc': 'shutdown.exe was started with a shutdown, restart, hibernate or logoff style switch.',
                      'fields': ['technique_value = the shutdown command line',
                                 'process_name = shutdown.exe',
                                 'parent_process_name = what ran it',
                                 "json_extract_scalar(event_data,'$.root_process_name') = root of the chain when different"],
                      'generic': True,
                      'match': 'process_command_line',
                      'narrow': ["parent_process_name = 'oracle.exe' or json_extract_scalar(event_data,'$.root_process_name') = 'oracle.exe'",
                                 "process_command_line LIKE '%/f%' or '% /t 0%' (forced, immediate)"],
                      'trigger': 'classify2 OnProcessCreate (t_detect.lua:4284) for shutdown.exe when the cmdline contains any of /r /s /g /p /h or '
                                 'the dash forms, once per day per parent plus cmdline.',
                      'why': 'Any ordinary scripted or admin reboot matches; the switch list is broad (substring match on -s, -p and similar).'},
 'process_spawn_cmd': {'desc': 'cmd.exe was started; recorded for every spawn.',
                       'fields': ['technique_value = full command line',
                                  'process_name = cmd.exe',
                                  'process_command_line = same command line',
                                  'parent_process_name = launcher (oracle.exe)'],
                       'generic': True,
                       'match': 'process_command_line',
                       'narrow': ["parent_process_name = 'oracle.exe'"],
                       'trigger': 'classify2 bare entry for cmd.exe, no pattern, 1/day per parent+cmdline (t_detect.lua:3509).',
                       'why': 'Fires unconditionally on any cmd.exe spawn; the comment says it replaces classify1 dr_exec_4.'},
 'process_spawn_powershell': {'desc': 'powershell.exe was started; recorded for every spawn, and the summary notes an encoded command when present.',
                              'fields': ['technique_value = full command line',
                                         'process_name = powershell.exe (the spawned process)',
                                         'process_command_line = same command line',
                                         'parent_process_name = launcher (oracle.exe, cmd.exe)'],
                              'generic': True,
                              'match': 'process_command_line',
                              'narrow': ["parent_process_name = 'oracle.exe'", "technique_summary LIKE '%encoded command%'"],
                              'trigger': 'classify2 ProcessCreate of powershell.exe: first entry matches -e/-enc style encoded command, second is a '
                                         'bare catch-all; 1/day per parent+cmdline (t_detect.lua:4300,4307).',
                              'why': 'Bare entry fires unconditionally on any powershell.exe spawn (the code comment says so).'},
 'process_spawn_python': {'desc': 'A Python interpreter (python, python2/3, pythonw, ipy variants) was started; recorded for every spawn.',
                          'fields': ['technique_value = full command line',
                                     'process_name = interpreter exe name',
                                     'process_command_line = same',
                                     'parent_process_name = launcher'],
                          'generic': True,
                          'match': 'process_command_line',
                          'narrow': ["parent_process_name = 'oracle.exe'"],
                          'trigger': 'classify2 bare entries for python.exe, python2.exe, python3.exe, pythonw.exe, ipy.exe, ipyw.exe, ipy32.exe, '
                                     'ipyw32.exe; 1/day per parent+cmdline (t_detect.lua:4312-4319).',
                          'why': 'Unconditional on any Python interpreter spawn; sample data is dominated by python parent python and RMM agents.'},
 'process_ssh_tunneling_connect': {'desc': 'An ssh.exe or plink.exe (or ssh/putty product) started with a -R remote-forward option, then connected '
                                           'out to a public IP: a reverse SSH tunnel.',
                                   'fields': ['technique_value = ssh/plink command line',
                                              'process_command_line = same command line',
                                              'destination_ip / destination_port = the SSH server',
                                              'parent_process_name = launcher of the tunnel'],
                                   'generic': False,
                                   'match': 'process_command_line',
                                   'narrow': ["parent_process_name = 'oracle.exe'"],
                                   'trigger': 't_detect_network.lua:2625 in OnIpConnect: process spid was flagged by OnProcessCreate (cmdline '
                                              'matches -R <port>) and connects to a non-private, non-loopback IP; once per cmdline+IP per day.',
                                   'why': ''},
 'process_system_recent_lowrep_exec': {'desc': 'A SYSTEM process is a low-reputation exe written in the last day by a non-SYSTEM writer, or loaded '
                                               'such a DLL.',
                                       'fields': ['technique_value = path of the exe or DLL',
                                                  "json_extract_scalar(event_data,'$.source') = proc_create or dll_load",
                                                  "json_extract_scalar(event_data,'$.writer_process_name') / '$.writer_process_command_line' = who "
                                                  'wrote the file',
                                                  'process_name = the SYSTEM process (the loader for dll_load)'],
                                       'generic': False,
                                       'match': 'technique_value',
                                       'narrow': ["json_extract_scalar(event_data,'$.writer_process_name') = 'oracle.exe'"],
                                       'trigger': '_ReportSystemLowRepRecentExec (t_detect_priv.lua:726) from OnProcessCreate or '
                                                  'OnFileSyncSection_DistrustedImage, once per binary hash per day.',
                                       'why': ''},
 'process_uac_consent_elevation': {'desc': 'A high-integrity or SYSTEM process was started through a broker (such as AppInfo) on behalf of a '
                                           'lower-integrity requester, consistent with a UAC consent elevation.',
                                   'fields': ['technique_value = path of the elevated child',
                                              'process_name/process_command_line = the requester that asked for elevation',
                                              "json_extract_scalar(event_data,'$.child_integrity') / '$.inherit_integrity' = integrity levels",
                                              "json_extract_scalar(event_data,'$.child_process') = elevated child name"],
                                   'generic': False,
                                   'match': 'technique_value',
                                   'narrow': ["json_extract_scalar(event_data,'$.inherit_path') in Oracle or user-writable paths"],
                                   'trigger': 'OnProcessCreate (t_detect_priv.lua:406), recorded only in Monitor Mode, when child integrity is High '
                                              'or higher, requester integrity is lower, the broker differs from the requester, throttled hourly per '
                                              'requester and child path.',
                                   'why': ''},
 'process_w3wp_susp_child': {'desc': 'A listed recon or LOLBin child process (whoami, ipconfig, cmd with recon, powershell with download flags, '
                                     'etc.) was run under oracle.exe, a web shell / OS command injection pattern.',
                             'fields': ['technique_value = the PARENT process name of the child (for example cmd.exe), not the command',
                                        'process_command_line = the child command line (whoami, ipconfig...)',
                                        "json_extract_scalar(event_data,'$.root_process_command_line') = the oracle.exe command line (app pool)",
                                        "json_extract_scalar(event_data,'$.dosobfuscation') / '$.redirection' = 'true' when the parent cmdline shows "
                                        "obfuscation or '>'"],
                             'generic': False,
                             'match': 'process_command_line',
                             'narrow': ["json_extract_scalar(event_data,'$.dosobfuscation') = 'true'",
                                        "process_name IN ('whoami.exe','systeminfo.exe','net.exe') for recon"],
                             'trigger': 'OnProcessCreate_viaIis (t_detect_persist.lua:690) when the child is in the SUSP_CHILD list, its cmdline '
                                        'matches (for cmd/powershell), and the root process is oracle.exe; one per day per parent and child name.',
                             'why': ''},
 'process_winrm_ps_runspace': {'desc': 'A WinRM PowerShell remoting session started: wsmprovhost.exe loaded System.Management.Automation.dll within '
                                       'a minute of a remote network logon (Evil-WinRM or Enter-PSSession style).',
                               'fields': ['technique_value = the wsmprovhost.exe command line',
                                          "json_extract_scalar(event_data,'$.source_ip') = IP the session came from",
                                          "json_extract_scalar(event_data,'$.target_user') = DOMAIN\\user that logged on",
                                          "json_extract_scalar(event_data,'$.auth_package') = NTLM or Kerberos",
                                          "json_extract_scalar(event_data,'$.workstation_name') = client workstation name, '-' if none"],
                               'generic': False,
                               'match': 'technique_value',
                               'narrow': ["json_extract_scalar(event_data,'$.auth_package') = 'NTLM'",
                                          "json_extract_scalar(event_data,'$.source_ip') not in admin ranges"],
                               'trigger': '_reportPsRunspace (t_detect_lateral.lua:676) after OnFileSyncSection (line 742) pairs the DLL load by '
                                          'wsmprovhost.exe with a non-local type-3 logon; excluded for SYSTEM/service SIDs and some monitoring '
                                          'users; daily per user and source IP.',
                               'why': ''},
 'rdp_brute_force': {'desc': 'A logon (type 3, 7 or 10) from a public IP succeeded after 5 or more failed logons from that IP for the same user.',
                     'fields': ['technique_value = account name that logged on',
                                'account_name / account_domain = account (from the Auth event, probably)',
                                'source_ip = attacker IP',
                                'event_data.failure_count = number of failures; authsuccess_authentication_package = NTLM, Kerberos etc'],
                     'generic': False,
                     'match': 'technique_value',
                     'narrow': ["json_extract_scalar(event_data,'$.authsuccess_authentication_package') = 'NTLM'"],
                     'trigger': 't_detect_creds.lua:1033 via OnAuthFailure_summary / OnAuthSuccess (callers at lines 1342 and 1397): failure summary '
                                'count >= 5, public source IP, success of the same user+IP; once per user+IP+spid per day.',
                     'why': ''},
 'rdp_session_suspicious': {'desc': 'A successful RDP logon from a non-loopback address that was followed within a minute by a Remote Desktop '
                                    'service network connection from the same IP.',
                            'fields': ['technique_value = the logged-on user name',
                                       "json_extract_scalar(event_data,'$.remote_ip') = RDP client IP",
                                       "json_extract_scalar(event_data,'$.target_domain_name') = account domain",
                                       'source_ip / destination_ip = filled from the connection and logon events (direction logic not fully '
                                       'verified)'],
                            'generic': True,
                            'match': 'technique_value',
                            'narrow': ["json_extract_scalar(event_data,'$.remote_ip') NOT IN your admin/jump-host ranges",
                                       "json_extract_scalar(event_data,'$.target_user_name') NOT IN expected admins"],
                            'trigger': 'OnIpConnectComplete (t_techniques.lua:591) correlates an AuthSuccess RDP logon (cached up to 2 minutes) with '
                                       'a connection owned by a termsvcs/TermService process, within 1 minute.',
                            'why': 'Despite the name, nothing about the logon is judged suspicious; every correlated external RDP session records '
                                   'it.'},
 'reg_defender_feature_disabled': {'desc': 'A Defender registry value was set to turn off real-time monitoring, cloud reporting or sample '
                                           'submission, or to hide Security Center notifications.',
                                   'fields': ['technique_value = command line of the process that set the value (the root process if it was a '
                                              'LOLBIN)',
                                              'reg_path = the Defender key written (probably, from the Reg event)',
                                              'technique_summary names the value set (for example DisableRealtimeMonitoring to 1)',
                                              'process_name = the process that wrote the value'],
                                   'generic': False,
                                   'match': 'reg_path',
                                   'narrow': [],
                                   'trigger': 'RegSetValue DWORD under Windows Defender Real-Time Protection or Spynet, or Security Center '
                                              'Notifications, with DisableRealtimeMonitoring=1, SpynetReporting=0 or SubmitSamplesConsent=2; GPO and '
                                              'offline-hive writes and some management tools excluded (t_detect_evade.lua:1948).',
                                   'why': ''},
 'reg_kernel_driver_service_installed': {'desc': 'A kernel-driver service (type 1) was registered whose binary was written to disk in the last 24 '
                                                 'hours.',
                                         'fields': ['technique_value = driver file path (service image path)',
                                                    'service_name = name of the new service (filled from a mocked ServiceCreated event)',
                                                    "event_data service_creator = process that created the service; is_non_services_creator = 'true' "
                                                    'if not services.exe',
                                                    'event_data writer_process_path / writer_process_rep, in_susp_dir, is_interactive_driver_write'],
                                         'generic': False,
                                         'match': 'technique_value',
                                         'narrow': ["json_extract_scalar(event_data,'$.is_non_services_creator') = 'true'",
                                                    "json_extract_scalar(event_data,'$.in_susp_dir') = 'true'",
                                                    "json_extract_scalar(event_data,'$.writer_process_path') like '%oracle.exe'"],
                                         'trigger': 'Service registry add with service type 1 and a driver file written within 24h, not on the '
                                                    'broad-path or writer exclusions; 1/day per writer+driver path (t_detect_evade.lua:4266).',
                                         'why': ''},
 'reg_modify': {'desc': 'A registry value was written by a suspicious process (6a), or a service, IFEO debugger or startup Run entry was added by a '
                        'non-clean process (6b).',
                'fields': ['technique_value = registry key path',
                           'technique_summary = names process, key and value or service',
                           'event_data (6b) = service_name, service_binary, or target (IFEO / Run command)',
                           'reg_value_name / reg_value_data = value written (likely, Reg flattening)'],
                'generic': True,
                'match': 'reg_path',
                'narrow': ['event_data service_binary or target containing \\temp\\ or powershell',
                           "reg_path LIKE '%\\currentversion\\run%' or '%image file execution options%'"],
                'trigger': '6a: RegSetValue in aggressive mode by a low-rep/recent/script-engine/LOLBin/crypto process under a day old '
                           '(t_techniques.lua:756); 6b: RegAdd_Service/IFEO/Startup by a non-likely-clean process (t_techniques.lua:1226-1283).',
                'why': 'Two handlers with different gating; sample data shows system processes (services.exe, userinit.exe) writing keys, so the '
                       'name says little without the key and value.'},
 'reg_modify_firewall': {'desc': 'A process set a Windows Firewall registry value that disables a profile or hides policy, or edited a firewall rule '
                                 'value.',
                         'fields': ['technique_value = registry path written',
                                    'event_data = firewall_profile (profile key name; first handler only)',
                                    'process_name = process that set the value',
                                    'reg_value_name / reg_value_data = value written (likely, Reg flattening)'],
                         'generic': False,
                         'match': 'reg_path',
                         'narrow': [],
                         'trigger': 'RegSetValue under SharedAccess\\...\\FirewallPolicy with EnableFirewall = 0 (t_detect_evade.lua:5006), or in '
                                    'aggressive mode a sensitive firewall value/rule edit (t_detect.lua:19520); both throttled 1/day.',
                         'why': ''},
 'reg_run_dialog': {'desc': 'Explorer wrote a command with arguments into the RunMRU registry key, meaning a command was typed into the Windows Run '
                            'dialog (ClickFix style).',
                    'fields': ['technique_value = the command typed into the Run dialog',
                               'process_name = explorer.exe (the writer)',
                               'reg_path = the RunMRU key under HKU\\<sid>'],
                    'generic': False,
                    'match': 'technique_value',
                    'narrow': [],
                    'trigger': 'OnRegSetValue (t_detect_execution.lua:1700) fires when explorer.exe sets a RunMRU value (not MRUList) holding a '
                               'command with more than one argument, throttled hourly per command.',
                    'why': ''},
 'reg_safe_mode_run_key_installed': {'desc': 'A process wrote a registry Run entry flagged for Safe Mode persistence (the smpersist colour).',
                                     'fields': ['technique_value = registry path written',
                                                'reg_value_name / reg_value_data = Run value name and its data (from Reg events per '
                                                'FlattenTechniqueEvents)',
                                                'technique_summary = names the process and the Run value',
                                                'process_name = process that wrote the key'],
                                     'generic': False,
                                     'match': 'reg_path',
                                     'narrow': [],
                                     'trigger': 'RegAdd_Startup event carrying the smpersist colour; throttled 1/day per process, path, value name '
                                                'and value (t_detect_evade.lua:5485).',
                                     'why': ''},
 'reg_safe_mode_service_installed': {'desc': 'A process created a service registry key under SafeBoot, so the service starts in Safe Mode.',
                                     'fields': ['technique_value = registry path of the SafeBoot service key',
                                                'event_data = service_name, sb_mode (Minimal/Network), service_image_path, service_principal, '
                                                'service_start_type',
                                                'process_name = process that created the key',
                                                'reg_path = key path (likely, Reg flattening)'],
                                     'generic': False,
                                     'match': 'reg_path',
                                     'narrow': ['event_data service_image_path outside \\windows\\ and \\program files\\'],
                                     'trigger': 'RegAdd_SBService event with process, subkey and Safe Boot mode; throttled 1/day per process, '
                                                'service and mode (t_detect_evade.lua:5419).',
                                     'why': ''},
 'reg_software_discovery_enum': {'desc': 'A process read the registry SOFTWARE root or an Uninstall key, which lists installed software.',
                                 'fields': ['technique_value = the registry key path queried',
                                            'reg_path = same key path (probably, from the Reg event)',
                                            'event_data case = why it was kept: HighRisk, RemoteReg, LowRep, RecentlyWritten, ScriptEng, ProxyExec, '
                                            'Lolbin or Sideload (absent if none)',
                                            'event_data is_remote = set when the query came over remote registry'],
                                 'generic': True,
                                 'match': 'reg_path',
                                 'narrow': ["json_extract_scalar(event_data,'$.case') is not null", "parent_process_name = 'oracle.exe'"],
                                 'trigger': 'RegQueryKey on SOFTWARE or Uninstall paths by a process not excluded as Sophos, likely-clean, installer '
                                            'or listed management agents; throttled per spid+path, high-risk cases always kept and others sampled '
                                            '(t_techniques.lua:2409).',
                                 'why': 'Many programs read these keys; only some cases (HighRisk, RemoteReg, ProxyExec, monitor mode) are recorded '
                                        'in full, so absence is not evidence either.'},
 'schedtask_file_write_regmod': {'desc': 'A scheduled task was registered whose action runs encoded PowerShell, adds a local admin, or runs a file '
                                         'recently written by a non-clean process.',
                                 'fields': ['technique_value = the task action command line',
                                            'reg_path = the registry key of the task',
                                            "json_extract_scalar(event_data,'$.target_write_proc_cmd') = command line of the process that wrote the "
                                            'task target (when found)',
                                            'process_name = the process that wrote the registry; in the sample the Task Scheduler svchost, so not '
                                            'the true creator'],
                                 'generic': False,
                                 'match': 'technique_value',
                                 'narrow': ["technique_summary LIKE '%masquerade%' for spoofed task names",
                                            "technique_value LIKE '%-enc%' or '%net localgroup administ%'"],
                                 'trigger': 'OnReg_ScheduledTaskAction (t_detect_persist.lua:264) on the task registry write; the default 1 in '
                                            '100,000 sampling drops other Exec tasks, so only suspicious-cmdline and recent-file branches normally '
                                            'record.',
                                 'why': ''},
 'screen_connect_session': {'desc': 'ScreenConnect.ClientService.exe started with a relay host (&h=) and port (&p=) on its command line, i.e. a '
                                    'configured ScreenConnect client session.',
                            'fields': ['technique_value = path of the ScreenConnect client service exe (relay host is only an index key, not a '
                                       'column)',
                                       'process_command_line = full cmdline containing &h= relay host, &p= port, &e= session type, &s= session id',
                                       'parent_process_name = launcher (normally services.exe)'],
                            'generic': False,
                            'match': 'process_command_line',
                            'narrow': ["process_command_line like '%&h=%' with a relay host that is not your own ScreenConnect server"],
                            'trigger': 't_detect_execution.lua:1195 and :1204 in OnProcessCreate: procname screenconnect.clientservice.exe, not '
                                       'benign, cmdline has &h= and &p=; once per day per session type/role/relay host/port.',
                            'why': ''},
 'secetw_local_memory_modification': {'desc': 'A process allocated, wrote or re-protected its own memory in a suspicious pattern, or loaded a '
                                              'suspicious module after allocation.',
                                      'fields': ['technique_value = event_value of the raised event (content not verified)',
                                                 'event_data = activity_type (query id e.g. alloc_write, alloc_protect), event_count, module_path_N, '
                                                 'mem_operation_N, image_load_module_N',
                                                 'process_name = process modifying its memory',
                                                 "technique_summary = 'N suspicious memory operations on <modules>'"],
                                      'generic': False,
                                      'match': 'technique_summary',
                                      'narrow': ["event_data activity_type IN ('alloc_write','write_protect','alloc_protect')"],
                                      'trigger': 'OnLocalMemoryModification (ETW memory events) in monitor mode only; hourly throttle per process, '
                                                 'sha256 and query id (t_detect_evade.lua:6772).',
                                      'why': ''},
 'secetw_process_remote_thread_injection': {'desc': 'A process wrote at least 256 bytes of shellcode into another process and started a new remote '
                                                    'thread there (injection).',
                                            'fields': ['technique_value = full path of the injecting process',
                                                       "technique_summary = '<injector> allocated N bytes in a new thread in a remote process, "
                                                       "<target>, and injected shellcode'",
                                                       'process_name = probably the injecting process (not verified)',
                                                       'target_process_name = probably the injected process (not verified)'],
                                            'generic': False,
                                            'match': 'technique_value',
                                            'narrow': ["process_name or parent_process_name = 'oracle.exe'",
                                                       'target_process_name is not a security or debugging tool'],
                                            'trigger': 'MsIntel_RemoteThreadInjection event with caller, target and written byte count known; 1/hour '
                                                       'per injector parent+injector+target names (t_detect_evade.lua:2719; the 256-byte minimum is '
                                                       'from the table description and is not verified in this handler).',
                                            'why': ''},
 'silent_anydesk_install': {'desc': 'anydesk.exe was started with both --install and --silent on the command line.',
                            'fields': ['technique_value = full AnyDesk command line',
                                       'process_command_line = same',
                                       'parent_process_name = launcher of the installer',
                                       'event_data.root_process_name = top of the chain when different'],
                            'generic': False,
                            'match': 'process_command_line',
                            'narrow': ["parent_process_name = 'oracle.exe' or json_extract_scalar(event_data,'$.root_process_name') = 'oracle.exe'"],
                            'trigger': 't_detect.lua:4137 in classify2.OnProcessCreate: process anydesk.exe, cmdline matches --install*--silent '
                                       '(either order); known deployment tools excluded.',
                            'why': ''},
 'startup_folders_file_write': {'desc': 'A process wrote a file into a Startup folder, a common persistence location. Text, log, tmp and desktop.ini '
                                        'files are ignored.',
                                'fields': ['technique_value = full path of the file written',
                                           'process_name/process_command_line = the writing process',
                                           "json_extract_scalar(event_data,'$.process_path') = writer path",
                                           "json_extract_scalar(event_data,'$.parent_process_path') = writer parent path"],
                                'generic': False,
                                'match': 'technique_value',
                                'narrow': ['technique_value ends with .exe/.bat/.cmd/.vbs/.ps1/.lnk/.hta/.js',
                                           "parent_process_name = 'oracle.exe' or writer path in user-writable folders (installers like EC2Launch and "
                                           'RustDesk appear in sample)'],
                                'trigger': 'OnFileOpen_WriteStartup (t_detect_persist.lua:866) on the derived startup-folder write event, throttled '
                                           'daily per parent, process and file path.',
                                'why': ''},
 'user_logon_pass_the_hash': {'desc': 'A logon that looks like pass-the-hash: logon type 9 (Negotiate via seclogo) with outbound credentials, or an '
                                      'NTLM network logon in aggressive mode.',
                              'fields': ['technique_value = outbound user name (seclogo case) or target user name (NTLM case)',
                                         'account_name / account_sid = target account (Auth events fill these; not in the listed columns)',
                                         'source_ip = logon source address (Auth events)',
                                         'technique_summary = package, logon type, user and source IP (NTLM case)'],
                              'generic': False,
                              'match': 'technique_value',
                              'narrow': [],
                              'trigger': 'Auth success with LogonType 9 + Negotiate + LogonProcessName seclogo and outbound user/domain '
                                         '(t_techniques.lua:446); or NTLM network logon in aggressive classification mode only (t_detect.lua:14820).',
                              'why': ''}}
