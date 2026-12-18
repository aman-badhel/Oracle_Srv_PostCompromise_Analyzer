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
ORDER BY time DESC
LIMIT 1000000
