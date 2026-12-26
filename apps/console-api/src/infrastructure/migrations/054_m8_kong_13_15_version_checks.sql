-- SQL054: align persisted Kong version checks with Kong OSS 1.3.x-1.5.x support.
-- Historical migrations 000-053 stay immutable.
ALTER TABLE config_snapshot_versions DROP CONSTRAINT config_snapshot_versions_kong_version_check;
ALTER TABLE config_snapshot_versions ADD CONSTRAINT config_snapshot_versions_kong_version_check CHECK (kong_version ~ '^1\.[345]\.\d+$');

ALTER TABLE configuration_plan_versions DROP CONSTRAINT configuration_plan_versions_kong_version_check;
ALTER TABLE configuration_plan_versions ADD CONSTRAINT configuration_plan_versions_kong_version_check CHECK (kong_version ~ '^1\.[345]\.\d+$');

DO $m$ DECLARE def text; nxt text; BEGIN
  def := pg_get_functiondef('m11_validate_target_result_observation(entity_change_target_result_observations,text)'::regprocedure);
  nxt := replace(def, 'v_cluster.version!~''^1\.5\.[0-9]+$''', 'v_cluster.version!~''^1\.[345]\.[0-9]+$''');
  IF nxt = def THEN RAISE EXCEPTION 'SQL054: target-result observation version anchor not found'; END IF;
  EXECUTE nxt;
END $m$;
