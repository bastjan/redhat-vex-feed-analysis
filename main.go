package main

import (
	"crypto/sha1"
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
)

var schema = `
create table documents(
	doc blob,
	id TEXT AS (doc ->> '$.document.tracking.id') STORED unique NOT NULL,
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
	key TEXT,
	value ANY
) strict;
`

func main() {
	if err := run(); err != nil {
		fmt.Println("Error:", err)
		os.Exit(1)
	}
	fmt.Println("Done.")
}

func run() error {
	db, err := sql.Open("sqlite3", "file:feed.db")
	if err != nil {
		return fmt.Errorf("error opening database: %w", err)
	}
	defer db.Close()

	if err := ensureSchema(db, schema); err != nil {
		return fmt.Errorf("error initializing schema: %w", err)
	}

	var mostRecentChangeInDatabase time.Time
	if err := db.QueryRow(`SELECT change_date FROM documents ORDER BY unixepoch(change_date) DESC LIMIT 1`).Scan(&mostRecentChangeInDatabase); err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("error querying most recent change date: %w", err)
	}
	if mostRecentChangeInDatabase.IsZero() {
		fmt.Println("No documents in database yet.")
	} else {
		fmt.Println("Most recent change in database:", mostRecentChangeInDatabase)
	}

	deletions := make(map[string]time.Time)
	for record, err := range readCSVWithTimestamps("feed/deletions.csv") {
		if err != nil {
			return fmt.Errorf("error reading deletes CSV: %w", err)
		}
		deletions[record.path] = record.timestamp
	}

	fmt.Println("Ingesting documents ...")
	insertStmt, err := db.Prepare(`
WITH new_doc AS MATERIALIZED (
  SELECT
    jsonb(?) AS doc,
    ? AS change_date,
    ? AS delete_date
)
INSERT INTO documents (
  doc,
  change_date,
  delete_date,
  cvss3_base_score,
  aggregate_severity
)
SELECT
  doc,
  change_date,
  delete_date,
  (
    SELECT max(scores.value ->> '$.cvss_v3.baseScore')
    FROM jsonb_each(new_doc.doc, '$.vulnerabilities') AS vulnerabilities
    JOIN jsonb_each(vulnerabilities.value, '$.scores') AS scores
  ) AS cvss3_base_score,
  doc ->> '$.document.aggregate_severity.text' AS aggregate_severity
FROM new_doc
WHERE true
ON CONFLICT (id) DO UPDATE SET
  doc = excluded.doc,
  change_date = excluded.change_date,
  delete_date = excluded.delete_date,
  cvss3_base_score = excluded.cvss3_base_score,
  aggregate_severity = excluded.aggregate_severity
`)
	if err != nil {
		return fmt.Errorf("error preparing insert statement: %w", err)
	}
	defer insertStmt.Close()

	for record, err := range readCSVWithTimestamps("feed/changes.csv") {
		if err != nil {
			return fmt.Errorf("error reading changes CSV: %w", err)
		}
		if !record.timestamp.After(mostRecentChangeInDatabase) {
			continue
		}

		data, err := os.ReadFile(filepath.Join("feed", record.path))
		if err != nil {
			return fmt.Errorf("error reading file: %w", err)
		}
		if _, err := insertStmt.Exec(data, nilIfZero(record.timestamp), nilIfZero(deletions[record.path])); err != nil {
			return fmt.Errorf("error inserting document: %w", err)
		}
	}

	return nil
}

func ensureSchema(db *sql.DB, schema string) error {
	return inTx(db, func(tx *sql.Tx) error {
		schemaVersion := fmt.Sprintf("%x", sha1.Sum([]byte(schema)))
		var metaExists bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'meta');`).Scan(&metaExists); err != nil {
			return fmt.Errorf("error checking meta table existence: %w", err)
		}
		if !metaExists {
			fmt.Println("Initializing schema ...")
			if _, err := tx.Exec(schema); err != nil {
				return fmt.Errorf("error creating schema: %w", err)
			}
			if _, err := tx.Exec("INSERT INTO meta (key, value) VALUES ('schema', ?);", schemaVersion); err != nil {
				return fmt.Errorf("error writing schema metadata: %w", err)
			}
			return nil
		} else {
			var existingSchemaVersion string
			if err := tx.QueryRow(`SELECT value FROM meta WHERE key = 'schema';`).Scan(&existingSchemaVersion); err != nil {
				return fmt.Errorf("error checking schema version: %w", err)
			}
			if existingSchemaVersion != schemaVersion {
				return errors.New("schema version mismatch, please recreate the database")
			}
		}
		return nil
	})
}

func nilIfZero(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

type timestampRecord struct {
	path      string
	timestamp time.Time
}

func readCSVWithTimestamps(filePath string) iter.Seq2[timestampRecord, error] {
	return func(yield func(timestampRecord, error) bool) {
		file, err := os.Open(filePath)
		if err != nil {
			yield(timestampRecord{}, err)
			return
		}
		defer file.Close()

		scanner := csv.NewReader(file)
		scanner.ReuseRecord = true
		for {
			record, err := scanner.Read()
			if err != nil {
				if err != io.EOF {
					yield(timestampRecord{}, err)
				}
				return
			}
			if len(record) != 2 {
				fmt.Println("Skipped record, unexpected row count", record)
				continue
			}
			timestamp, err := time.Parse(time.RFC3339, record[1])
			if err != nil {
				fmt.Println("Skipped record, invalid timestamp", record)
				continue
			}
			if !yield(timestampRecord{path: record[0], timestamp: timestamp}, nil) {
				return
			}
		}
	}
}

func inTx(db interface{ Begin() (*sql.Tx, error) }, fn func(*sql.Tx) error) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}

	if err := fn(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}
