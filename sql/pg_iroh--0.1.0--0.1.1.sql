CREATE FUNCTION pg_iroh_ready() RETURNS boolean
AS 'MODULE_PATHNAME', 'pg_iroh_ready'
LANGUAGE C VOLATILE PARALLEL SAFE;
REVOKE ALL ON FUNCTION pg_iroh_ready() FROM PUBLIC;
COMMENT ON FUNCTION pg_iroh_ready() IS 'Current helper startup readiness observed by supervisor; not continued relay or backend health';
