-- The endpoint licence that each intrusion-set customer's detections carry in the window: MTR (the MDR service)
-- or XDR. analyze.py fills in the customer ID list, 2,000 customers per query. Rows from other detection sources
-- have no meta_licence and are left out.
SELECT
    customer_id,
    json_extract_scalar(raw, '$.meta_licence') AS licence,
    COUNT(*) AS detections
FROM mdr_ioc_base_data
WHERE
    ingest_date >= <FromDate>
    AND ingest_date <= <ToDate>
    AND ioc_created_at >= from_iso8601_timestamp(<FromDateISO>)
    AND ioc_created_at <= from_iso8601_timestamp(<ToDateISO>)
    AND customer_id IN (<CustomerIds>)
    AND json_extract_scalar(raw, '$.meta_licence') IS NOT NULL
GROUP BY 1, 2
LIMIT 1000000
