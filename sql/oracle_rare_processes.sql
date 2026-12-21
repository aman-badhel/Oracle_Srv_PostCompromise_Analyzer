-- Processes spawned by oracle.exe, aggregated by name for rarity-based threat hunting.
-- Surfaces process names that are unusual for oracle.exe to spawn — a low customer_count means
-- few customers have ever seen oracle.exe start this process, making it a hunting lead.
-- The rarity threshold is applied in Python (analyze.py) after merging all regions.
-- CVE-2026-127507: oracle.exe spawning unexpected processes is the primary post-compromise signal.
SELECT
    LOWER(name)                        AS process_name,
    company_name,
    is_process_file_signed,
    ROUND(AVG(CAST(ml_score AS double)), 1)   AS avg_ml_score,
    ROUND(AVG(CAST(pua_score AS double)), 1)  AS avg_pua_score,
    MIN(global_rep)                    AS min_global_rep,
    COUNT(*)                           AS event_count,
    COUNT(DISTINCT customer_id)        AS customer_count,
    COUNT(DISTINCT endpoint_id)        AS host_count,
    MIN(cmdline)                       AS sample_cmdline
FROM process_activity_iceberg
WHERE
    stream_ingest_date >= <FromDate>
    AND stream_ingest_date <= <ToDate>
    AND ingestion_timestamp >= from_iso8601_timestamp(<FromDateISO>)
    AND ingestion_timestamp <= from_iso8601_timestamp(<ToDateISO>)
    AND LOWER(parent_name) = 'oracle.exe'
GROUP BY LOWER(name), company_name, is_process_file_signed
ORDER BY avg_ml_score DESC, customer_count ASC
LIMIT 10000
