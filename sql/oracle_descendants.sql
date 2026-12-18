-- Direct child processes of oracle.exe, in the window.
-- Source: runtime_activity_iceberg process start events where the parent is oracle.exe.
-- Note: unlike iis_descendants.sql there is no dedicated runtime technique for database processes,
-- so this captures depth 1 only (direct children of oracle.exe). Grandchildren and deeper are
-- visible only when they raise a detection hit or a runtime technique of their own.
SELECT
    time,
    customer_id,
    hostname,
    sophos_pid,
    endpoint_id,
    '' AS case_,
    '1' AS depth,
    'oracle' AS web_server,
    '' AS web_server_command_line,
    '' AS web_server_sophos_pid,
    process_name,
    process_original_name,
    process_path,
    process_command_line,
    process_sha256,
    parent_process_name,
    parent_process_path,
    parent_sophos_pid
FROM runtime_activity_iceberg
WHERE
    stream_ingest_date >= <FromDate>
    AND stream_ingest_date <= <ToDate>
    AND ingestion_timestamp >= from_iso8601_timestamp(<FromDateISO>)
    AND ingestion_timestamp <= from_iso8601_timestamp(<ToDateISO>)
    AND customer_id LIKE '%'
    AND internal_customer_id LIKE '%'
    AND LOWER(parent_process_name) = 'oracle.exe'
ORDER BY time DESC
LIMIT 1000000
