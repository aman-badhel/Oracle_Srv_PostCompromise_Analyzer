-- Test query: sample a small number of rows from process_activity_iceberg to explore its schema.
SELECT *
FROM process_activity_iceberg
WHERE
    stream_ingest_date >= <FromDate>
    AND stream_ingest_date <= <ToDate>
    AND ingestion_timestamp >= from_iso8601_timestamp(<FromDateISO>)
    AND ingestion_timestamp <= from_iso8601_timestamp(<ToDateISO>)
LIMIT 100
