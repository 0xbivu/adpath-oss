ALTER TABLE projects ADD COLUMN instance TEXT NOT NULL DEFAULT gen_random_uuid()::text;
