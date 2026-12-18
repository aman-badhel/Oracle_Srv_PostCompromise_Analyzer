-- Direct child processes of oracle.exe from process_activity_iceberg.
-- Richer than the runtime_activity_iceberg version: includes ML score, reputation,
-- signing status, PE metadata, username, and integrity level per process.
-- Column aliases kept compatible with analyze.py expectations.
SELECT
    time,
    customer_id,
    endpoint_id,
    hostname,
    sophos_pid,
    parent_sophos_pid,
    '' AS case_,
    '1' AS depth,
    'oracle' AS web_server,
    '' AS web_server_command_line,
    '' AS web_server_sophos_pid,
    name                          AS process_name,
    original_filename             AS process_original_name,
    path                          AS process_path,
    cmdline                       AS process_command_line,
    sha256                        AS process_sha256,
    parent_name                   AS parent_process_name,
    parent_path                   AS parent_process_path,
    ml_score,
    pua_score,
    global_rep,
    local_rep,
    is_process_file_signed,
    company_name,
    file_description,
    username,
    starting_integrity_level_name,
    public_ip
FROM process_activity_iceberg
WHERE
    stream_ingest_date >= <FromDate>
    AND stream_ingest_date <= <ToDate>
    AND ingestion_timestamp >= from_iso8601_timestamp(<FromDateISO>)
    AND ingestion_timestamp <= from_iso8601_timestamp(<ToDateISO>)
    AND LOWER(parent_name) = 'oracle.exe'
    AND (
        -- Command execution
        LOWER(name) IN ('cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe')
        -- LOLBins / Proxy execution
        OR LOWER(name) IN ('rundll32.exe', 'regsvr32.exe', 'msiexec.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'msbuild.exe', 'wmic.exe', 'forfiles.exe')
        -- Payload download / transfer
        OR LOWER(name) IN ('certutil.exe', 'bitsadmin.exe', 'curl.exe', 'wget.exe', 'ftp.exe', 'tftp.exe')
        -- Reconnaissance
        OR LOWER(name) IN ('whoami.exe', 'hostname.exe', 'ipconfig.exe', 'systeminfo.exe', 'tasklist.exe', 'net.exe', 'net1.exe', 'nltest.exe', 'quser.exe', 'query.exe', 'dsquery.exe', 'nslookup.exe')
        -- Lateral movement / Remote execution
        OR LOWER(name) IN ('psexec.exe', 'paexec.exe', 'winrs.exe', 'mstsc.exe', 'ssh.exe', 'plink.exe')
        -- Persistence / System modification
        OR LOWER(name) IN ('schtasks.exe', 'sc.exe', 'reg.exe', 'netsh.exe', 'vssadmin.exe', 'bcdedit.exe', 'wevtutil.exe')
        -- Additional interpreters
        OR LOWER(name) IN ('python.exe', 'pythonw.exe', 'perl.exe', 'ruby.exe', 'java.exe', 'javaw.exe', 'bash.exe')
        -- Safety net: catch novel/renamed tools Sophos ML flagged as suspicious
        OR ml_score > 50
    )
ORDER BY time DESC
LIMIT 1000000
