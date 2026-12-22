-- Every create adds up the records that wait for their content (D046).
CREATE INDEX files_pending ON files (charge) WHERE uploaded_at IS NULL;
