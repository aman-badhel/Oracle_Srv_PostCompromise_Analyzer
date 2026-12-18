-- Every detection and protection hit (any rule, any severity, any mode) in the window on the
-- intrusion set. analyze.py fills in the endpoint ID list, 2,000 servers per query.
SELECT
    CONCAT(to_iso8601(ioc_created_at), 'Z') AS ioc_time,
    customer_id,
    ELEMENT_AT(mapped_raw, 'meta_eid') AS endpoint_id,
    ELEMENT_AT(mapped_raw, 'meta_hostname') AS hostname,
    ELEMENT_AT(mapped_raw, 'query_name') AS query_name,
    ioc_detection_id,
    json_extract_scalar(raw, '$.detection_name') AS detection_name,
    json_extract_scalar(raw, '$.monitor_mode') AS monitor_mode,
    ioc_severity,
    json_extract_scalar(raw, '$.sophos_pid') AS sophos_pid,
    json_extract_scalar(raw, '$.process_name') AS process_name,
    json_extract_scalar(raw, '$.process_path') AS process_path,
    json_extract_scalar(raw, '$.process_cmd_line') AS cmdline,
    json_extract_scalar(raw, '$.process_parent_path') AS parent_path
FROM mdr_ioc_base_data
WHERE
    ingest_date >= <FromDate>
    AND ingest_date <= <ToDate>
    AND ioc_created_at >= from_iso8601_timestamp(<FromDateISO>)
    AND ioc_created_at <= from_iso8601_timestamp(<ToDateISO>)
    AND ELEMENT_AT(mapped_raw, 'meta_eid') IN (<EndpointIds>)
ORDER BY ioc_time DESC
LIMIT 1000000
