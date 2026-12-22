-- How much of its content a record's last upload brought before it broke
-- off. A client that deletes the record gets back budget only for the rest
-- (D021).
ALTER TABLE files ADD COLUMN received INTEGER NOT NULL DEFAULT 0;
