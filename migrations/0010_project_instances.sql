ALTER TABLE projects ADD COLUMN instance TEXT NOT NULL DEFAULT '';
UPDATE projects SET instance = lower(hex(randomblob(16)));

CREATE TRIGGER projects_assign_instance AFTER INSERT ON projects
WHEN new.instance = ''
BEGIN
    UPDATE projects SET instance = lower(hex(randomblob(16))) WHERE id = new.id;
END;
