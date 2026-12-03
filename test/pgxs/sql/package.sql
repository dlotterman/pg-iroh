CREATE EXTENSION pg_iroh;
SELECT pg_iroh_version();
SELECT pg_iroh_ready();
SELECT extversion FROM pg_extension WHERE extname = 'pg_iroh';
DROP EXTENSION pg_iroh;
SELECT count(*) FROM pg_proc WHERE proname IN ('pg_iroh_version', 'pg_iroh_ready', 'pg_iroh_stats');
