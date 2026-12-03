\echo Use "CREATE EXTENSION pg_iroh" to load this file. \quit
CREATE FUNCTION pg_iroh_version() RETURNS text
AS 'MODULE_PATHNAME', 'pg_iroh_version'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;
COMMENT ON FUNCTION pg_iroh_version() IS 'Compiled pg_iroh module version; not transport readiness';
CREATE FUNCTION pg_iroh_ready() RETURNS boolean
AS 'MODULE_PATHNAME', 'pg_iroh_ready'
LANGUAGE C VOLATILE PARALLEL SAFE;
REVOKE ALL ON FUNCTION pg_iroh_ready() FROM PUBLIC;
COMMENT ON FUNCTION pg_iroh_ready() IS 'Current helper startup readiness observed by supervisor; not continued relay or backend health';
CREATE FUNCTION pg_iroh_stats(
    OUT generation bigint, OUT observed_at timestamptz,
    OUT available boolean, OUT stale boolean,
    OUT endpoint_open boolean, OUT relay_required boolean, OUT relay_observation_known boolean,
    OUT relay_home_relays bigint, OUT relay_connected_relays bigint,
    OUT relay_error_relays bigint, OUT relay_auth_denied_relays bigint,
    OUT connections_accepted numeric, OUT connections_rejected numeric[],
    OUT bytes_to_backend numeric, OUT bytes_to_peer numeric,
    OUT setup_bucket_seconds double precision[], OUT setup_bucket_counts numeric[],
    OUT setup_count numeric, OUT setup_sum_seconds double precision
) RETURNS record
AS 'MODULE_PATHNAME', 'pg_iroh_stats'
LANGUAGE C VOLATILE PARALLEL SAFE;
REVOKE ALL ON FUNCTION pg_iroh_stats() FROM PUBLIC;
COMMENT ON FUNCTION pg_iroh_stats() IS 'Latest bounded helper statistics; filter available; stale after 3 seconds; counters reset per generation';
