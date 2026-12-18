-- Every runtime technique event (any technique except process_web_server_descendant) in the window on the
-- intrusion set. A runtime technique is behavioural telemetry the sensor records without raising a detection, so
-- it shows where we can SEE an attacker command even when no rule fired on it. process_web_server_descendant is
-- left out: it is how every command in the intrusion set was found, so it says nothing about visibility.
-- analyze.py fills in the endpoint ID list, 2,000 servers per query.
SELECT
    time,
    customer_id,
    hostname,
    endpoint_id,
    sophos_pid,
    technique_type,
    process_name,
    process_path,
    process_command_line,
    parent_process_name,
    parent_sophos_pid,
    json_extract_scalar(event_data, '$.case') AS case_,
    json_format(json_extract(event_data, '$.associated_evidence')) AS associated_evidence,
    -- VDL detections (amsi_scan, amsi_scan_detection, file_scan, file_scan_detection) put the detection name (e.g. TTP/1124-A)
    -- in the identities array of the extra data; several are joined with ';'. Empty for a scan that found nothing.
    array_join(try_cast(json_extract(event_data, '$.identities') AS array(varchar)), ';') AS identity
FROM runtime_activity_iceberg
WHERE
    stream_ingest_date >= <FromDate>
    AND stream_ingest_date <= <ToDate>
    AND ingestion_timestamp >= from_iso8601_timestamp(<FromDateISO>)
    AND ingestion_timestamp <= from_iso8601_timestamp(<ToDateISO>)
    AND subcategory = 'runtime_technique'
    AND technique_type <> 'process_web_server_descendant'
    AND endpoint_id IN (<EndpointIds>)
ORDER BY time DESC
LIMIT 1000000
