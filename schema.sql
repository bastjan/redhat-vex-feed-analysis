create table documents(
	doc blob,
	id TEXT AS (doc ->> '$.document.tracking.id') STORED UNIQUE NOT NULL,
	change_date TEXT NOT NULL,
	delete_date TEXT,
	aggregate_severity TEXT,
	cvss3_base_score REAL,
	title TEXT AS (doc ->> '$.document.title') VIRTUAL
) strict;
create index idx_documents_aggregate_severity on documents(aggregate_severity);
create index idx_documents_cvss3_base_score on documents(cvss3_base_score);
create index idx_documents_unixepoch_change_date on documents(unixepoch(change_date));

create table meta(
	key TEXT UNIQUE NOT NULL,
	value ANY
) strict;
