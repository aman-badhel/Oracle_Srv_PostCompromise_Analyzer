-- Depth-2 children: processes spawned by shells (cmd.exe, powershell.exe, etc.) that were themselves
-- direct children of oracle.exe. This captures the full attack chain:
--   oracle.exe → cmd.exe → whoami.exe / ipconfig.exe / net.exe etc.
-- The shell sophos_pids are collected from the depth-1 pull and filled in at runtime.
SELECT
    time,
    customer_id,
    endpoint_id,
    hostname,
    sophos_pid,
    parent_sophos_pid,
    '2'                           AS depth,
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
    AND parent_sophos_pid IN (<SophosPids>)
ORDER BY time DESC
LIMIT 1000000
