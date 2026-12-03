\echo Use "CREATE EXTENSION pg_iroh" to load this file. \quit
CREATE FUNCTION pg_iroh_version() RETURNS text
AS 'MODULE_PATHNAME', 'pg_iroh_version'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;
COMMENT ON FUNCTION pg_iroh_version() IS 'Compiled pg_iroh module version; not transport readiness';
