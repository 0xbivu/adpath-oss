DROP INDEX access_audit_recent;
CREATE INDEX access_audit_recent ON access_audit(recorded_at DESC, id DESC);
CREATE INDEX access_audit_project_recent ON access_audit(project, recorded_at DESC, id DESC);
CREATE INDEX access_audit_actor_recent ON access_audit(actor, recorded_at DESC, id DESC);
CREATE INDEX access_audit_action_recent ON access_audit(action, recorded_at DESC, id DESC);
CREATE INDEX access_audit_result_recent ON access_audit(result, recorded_at DESC, id DESC);
