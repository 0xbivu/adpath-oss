-- Keep endpoint foreign-key checks from scanning the kind filter index by project and dataset.
CREATE INDEX entities_by_kind ON entities(kind, project, dataset, id);
DROP INDEX entities_kind;
