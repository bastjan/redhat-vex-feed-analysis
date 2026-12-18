package main

import (
	"context"
	"crypto/sha1"
	"database/sql"
	_ "embed"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"log"
	"os"
	"redhatvexfeed/fetch"
	"redhatvexfeed/rocketchat"
	"slices"
	"strings"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
	"golang.org/x/sync/errgroup"
)

//go:embed schema.sql
var schema string

func main() {
	dbFile := flag.String("db", "feed.db", "path to the SQLite database file")
	flag.Parse()
	if flag.NArg() < 1 {
		log.Println("Usage: vex-feed <dir>|<url>")
		os.Exit(1)
	}
	if err := run(flag.Arg(0), *dbFile); err != nil {
		log.Println("Error:", err)
		os.Exit(1)
	}
	log.Println("Done.")
}

func run(feed string, dbFile string) error {
	db, err := sql.Open("sqlite3", fmt.Sprintf("file:%s", dbFile))
	if err != nil {
		return fmt.Errorf("error opening database: %w", err)
	}
	defer db.Close()

	if err := ensureSchema(db, schema); err != nil {
		return fmt.Errorf("error initializing schema: %w", err)
	}

	var fetcher fetch.Fetcher
	switch {
	case strings.HasPrefix(feed, "http://"), strings.HasPrefix(feed, "https://"):
		fetcher = fetch.NewHTTPFetcher(feed)
	default:
		fetcher = fetch.NewDirFetcher(feed)
	}

	if err := ingestFeed(db, fetcher); err != nil {
		return fmt.Errorf("error ingesting feed: %w", err)
	}

	crit, err := findCriticalDocuments(db)
	if err != nil {
		return fmt.Errorf("error finding critical documents: %w", err)
	}

	if err := reportCriticalDocuments(db, crit); err != nil {
		return fmt.Errorf("error reporting critical documents: %w", err)
	}

	return nil
}

type csvRecord struct {
	ID                 string
	Title              string
	CVSS3BaseScore     float64
	AggregateSeverity  string
	InitialReleaseDate string
}

func reportCriticalDocuments(db *sql.DB, crit []csvRecord) error {
	var rcc *rocketchat.Client
	if os.Getenv("ROCKETCHAT_BASE_URL") != "" {
		rcc = &rocketchat.Client{
			BaseURL:   os.Getenv("ROCKETCHAT_BASE_URL"),
			AuthToken: os.Getenv("ROCKETCHAT_AUTH_TOKEN"),
			UserID:    os.Getenv("ROCKETCHAT_USER_ID"),
		}
	}
	roomID := os.Getenv("ROCKETCHAT_ROOM_ID")

	w := os.Stdout
	_, _ = fmt.Fprintln(w, "ID\tTitle\tCVSS v3\tSeverity\tInitial Release Date")

	for _, r := range crit {
		if err := inTx(db, func(tx *sql.Tx) error {
			var reportedAt time.Time
			if err := tx.QueryRow(`SELECT reported_at FROM report WHERE id = ?`, r.ID).Scan(&reportedAt); err != nil && err != sql.ErrNoRows {
				return fmt.Errorf("error checking report: %w", err)
			}
			if reportedAt.IsZero() {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%.1f\t%s\t%s\n", r.ID, r.Title, r.CVSS3BaseScore, r.AggregateSeverity, r.InitialReleaseDate)
				if rcc != nil {
					message, err := rocketchat.Message(rocketchat.MessageData(r))
					if err != nil {
						return fmt.Errorf("error formatting Rocket.Chat message: %w", err)
					}
					if err := rcc.SendMessage(context.TODO(), roomID, message); err != nil {
						return fmt.Errorf("error sending Rocket.Chat message: %w", err)
					}
					time.Sleep(1 * time.Second)
				}
				_, err := tx.Exec(`INSERT INTO report (id, reported_at) VALUES (?, ?)`, r.ID, time.Now())
				if err != nil {
					return fmt.Errorf("error inserting report: %w", err)
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func findCriticalDocuments(db *sql.DB) ([]csvRecord, error) {
	rows, err := db.Query(`
SELECT
  d.id,
  d.title,
  d.cvss3_base_score,
  d.aggregate_severity,
  d.initial_release_date
FROM documents AS d
WHERE
  (d.cvss3_base_score > 8.5 OR d.aggregate_severity = 'Critical') AND
  d.delete_date IS NULL AND
  d.initial_release_date > ? AND
  (
    EXISTS (
        SELECT 1
        FROM jsonb_each(d.doc, '$.vulnerabilities') AS v,
            jsonb_each(v.value, '$.product_status.fixed') AS p
        WHERE
          p.value LIKE 'openshift-5.%' OR
          p.value LIKE 'openshift-4.22%' OR
          p.value LIKE 'openshift-4.23%'
    ) OR
    EXISTS (
      SELECT 1
      FROM jsonb_each(d.doc, '$.vulnerabilities') AS v,
          jsonb_each(v.value, '$.product_status.known_affected') AS p
      WHERE
        p.value LIKE 'openshift-5.%' OR
        p.value LIKE 'openshift-4.22%' OR
        p.value LIKE 'openshift-4.23%'
    )
  )
ORDER BY +d.initial_release_date;
`, time.Now().Add(-time.Hour*24*90))
	if err != nil {
		return nil, fmt.Errorf("error querying critical documents: %w", err)
	}

	var v []csvRecord
	for rows.Next() {
		var r csvRecord
		if err := rows.Scan(&r.ID, &r.Title, &r.CVSS3BaseScore, &r.AggregateSeverity, &r.InitialReleaseDate); err != nil {
			return nil, fmt.Errorf("error scanning row: %w", err)
		}
		v = append(v, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}

	return v, nil
}

func ingestFeed(db *sql.DB, fetcher fetch.Fetcher) error {
	var ingestCheckpoint time.Time
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'ingest_checkpoint'`).Scan(&ingestCheckpoint); err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("error querying most recent change date: %w", err)
	}
	if ingestCheckpoint.IsZero() {
		log.Println("No ingestion checkpoint found.")
	} else {
		log.Println("Ingestion checkpoint:", ingestCheckpoint)
	}

	deletions := make(map[string]time.Time)
	for record, err := range readCSVWithTimestamps(fetcher, "deletions.csv") {
		if err != nil {
			return fmt.Errorf("error reading deletes CSV: %w", err)
		}
		deletions[record.path] = record.timestamp
	}

	log.Println("Ingesting documents ...")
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

	changes := make([]timestampRecord, 0)
	for record, err := range readCSVWithTimestamps(fetcher, "changes.csv") {
		if err != nil {
			return fmt.Errorf("error reading changes CSV: %w", err)
		}
		if record.timestamp.Before(ingestCheckpoint) {
			break
		}
		changes = append(changes, record)
	}
	if len(changes) > 0 {
		newestChange := changes[0]
		log.Printf("Ingesting %d records up to %s", len(changes), newestChange.timestamp.Format(time.RFC3339))
	}

	slices.Reverse(changes)
	for records := range slices.Chunk(changes, 50) {
		var eg errgroup.Group
		eg.SetLimit(10)
		for _, record := range records {
			eg.Go(func() error {
				file, err := fetcher.Fetch(record.path)
				if err != nil {
					return fmt.Errorf("error reading file: %w", err)
				}
				defer file.Close()
				data, err := io.ReadAll(file)
				if err != nil {
					return fmt.Errorf("error reading file: %w", err)
				}
				if _, err := insertStmt.Exec(data, nilIfZero(record.timestamp), nilIfZero(deletions[record.path])); err != nil {
					return fmt.Errorf("error inserting document: %w", err)
				}
				return nil
			})
		}
		if err := eg.Wait(); err != nil {
			return err
		}
		var newestTimestamp time.Time
		for _, record := range records {
			if record.timestamp.After(newestTimestamp) {
				newestTimestamp = record.timestamp
			}
		}
		log.Printf("Updating ingest checkpoint to %s", newestTimestamp.Format(time.RFC3339))
		if _, err := db.Exec("INSERT INTO meta(key, value) VALUES (?, datetime(?)) ON CONFLICT(key) DO UPDATE SET value = datetime(?)", "ingest_checkpoint", newestTimestamp, newestTimestamp); err != nil {
			return fmt.Errorf("error updating ingest checkpoint: %w", err)
		}
	}

	if _, err := db.Exec("ANALYZE"); err != nil {
		return fmt.Errorf("error analyzing database: %w", err)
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
			log.Println("Initializing schema ...")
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

func readCSVWithTimestamps(fetcher fetch.Fetcher, filePath string) iter.Seq2[timestampRecord, error] {
	return func(yield func(timestampRecord, error) bool) {
		file, err := fetcher.Fetch(filePath)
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
				log.Println("Skipped record, unexpected row count", record)
				continue
			}
			timestamp, err := time.Parse(time.RFC3339, record[1])
			if err != nil {
				log.Println("Skipped record, invalid timestamp", record)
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
