-- PostgreSQL 18, psql -X -v ON_ERROR_STOP=1. Run as trusted administrator.
-- Required psql variables: db, owner, reader, agent, schema, table.
-- New roles only: deliberately fails rather than reusing an unaudited role.
-- Target database/schema/table must already exist and be owned by :owner.
-- Revoking PUBLIC database privileges affects ALL users; review first.
CREATE ROLE :"reader" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS;
CREATE ROLE :"agent" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 2;
-- The only membership is a narrowly scoped read group. No ability to SET ROLE
-- or administer that group; per-membership INHERIT is explicit (PG16+).
GRANT :"reader" TO :"agent" WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO :"agent";
\connect :db
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA :"schema" FROM PUBLIC;
REVOKE ALL ON TABLE :"schema".:"table" FROM PUBLIC;
GRANT USAGE ON SCHEMA :"schema" TO :"reader";
GRANT SELECT ON TABLE :"schema".:"table" TO :"reader";
-- Do not automatically grant access to future objects. Prevent PUBLIC EXECUTE
-- on future owner-created functions in ALL schemas of this database. Per-schema
-- REVOKE cannot subtract the global PUBLIC EXECUTE default. Existing functions
-- and any per-schema default EXECUTE grants need a separate audit.
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner"
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
-- Cooperative login defaults, NOT security ceilings. Users can SET them to 0.
ALTER ROLE :"agent" IN DATABASE :"db" SET statement_timeout = '1500ms';
ALTER ROLE :"agent" IN DATABASE :"db" SET lock_timeout = '300ms';
ALTER ROLE :"agent" IN DATABASE :"db" SET idle_in_transaction_session_timeout = '1500ms';
ALTER ROLE :"agent" IN DATABASE :"db" SET search_path = pg_catalog;
-- Set a SCRAM password separately via psql \password, never in a committed file.
