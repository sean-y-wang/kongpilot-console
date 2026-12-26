-- Rollback SQL054 (restores Kong 1.5.x-only SQL checks).
-- Refused while any Kong 1.3.x/1.4.x snapshot or plan version exists.
BEGIN;
DO $d$ BEGIN
  IF EXISTS(SELECT 1 FROM config_snapshot_versions WHERE kong_version !~ '^1\.5\.\d+$')
     OR EXISTS(SELECT 1 FROM configuration_plan_versions WHERE kong_version !~ '^1\.5\.\d+$') THEN
    RAISE EXCEPTION 'SQL054 rollback refused: non-1.5 snapshot or plan versions exist';
  END IF;
END $d$;
ALTER TABLE config_snapshot_versions DROP CONSTRAINT config_snapshot_versions_kong_version_check;
ALTER TABLE config_snapshot_versions ADD CONSTRAINT config_snapshot_versions_kong_version_check CHECK (kong_version ~ '^1\.5\.\d+$');
ALTER TABLE configuration_plan_versions DROP CONSTRAINT configuration_plan_versions_kong_version_check;
ALTER TABLE configuration_plan_versions ADD CONSTRAINT configuration_plan_versions_kong_version_check CHECK (kong_version ~ '^1\.5\.\d+$');
DO $m$ DECLARE def text; nxt text; BEGIN
  def := pg_get_functiondef('m11_validate_target_result_observation(entity_change_target_result_observations,text)'::regprocedure);
  nxt := replace(def, 'v_cluster.version!~''^1\.[345]\.[0-9]+$''', 'v_cluster.version!~''^1\.5\.[0-9]+$''');
  IF nxt = def THEN RAISE EXCEPTION 'SQL054 rollback: target-result observation version anchor not found'; END IF;
  EXECUTE nxt;
END $m$;
DELETE FROM schema_migrations WHERE name = '054_m8_kong_13_15_version_checks.sql';
COMMIT;
