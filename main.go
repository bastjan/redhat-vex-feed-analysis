package main

import (
	"bufio"
	"database/sql"
	"encoding/csv"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
)

var schema = `
create table if not exists documents(
	doc blob,
	change_date TEXT,
	delete_date TEXT,
	id TEXT AS (json_extract(doc, '$.document.tracking.id')) STORED unique,
	aggregate_severity TEXT AS (json_extract(doc, '$.document.aggregate_severity.text')) STORED,
	title TEXT AS (json_extract(doc, '$.document.title')) VIRTUAL
) strict
`

func main() {
	db, err := sql.Open("sqlite3", "file:feed.db")
	if err != nil {
		fmt.Println("Error opening database:", err)
		return
	}
	defer db.Close()

	var version string
	db.QueryRow(`SELECT sqlite_version()`).Scan(&version)
	fmt.Println("Sqlite:", version)

	if _, err := db.Exec(schema); err != nil {
		fmt.Println("Error creating documents table:", err)
		return
	}

	changes, err := readCSVWithTimestamps("feed/changes.csv")
	if err != nil {
		fmt.Println("Error reading changes CSV:", err)
		return
	}
	deletions, err := readCSVWithTimestamps("feed/deletions.csv")
	if err != nil {
		fmt.Println("Error reading deletes CSV:", err)
		return
	}

	index, err := os.Open("feed/index.txt")
	if err != nil {
		fmt.Println("Error opening index file:", err)
		return
	}
	defer index.Close()

	scanner := bufio.NewScanner(index)
	for scanner.Scan() {
		documentPath := scanner.Text()
		data, err := os.ReadFile(filepath.Join("feed", documentPath))
		if err != nil {
			fmt.Println("Error reading file:", err)
			return
		}
		if _, err := db.Exec("insert into documents(doc, change_date, delete_date) values(jsonb(?), ?, ?)",
			data,
			changes[documentPath],
			deletions[documentPath],
		); err != nil {
			fmt.Println("Error inserting document:", err)
			return
		}
	}

	if err := scanner.Err(); err != nil {
		log.Fatal(err)
	}
}

func readCSVWithTimestamps(filePath string) (map[string]*time.Time, error) {
	timestamps := make(map[string]*time.Time)
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	scanner := csv.NewReader(file)
	scanner.ReuseRecord = true
	for {
		record, err := scanner.Read()
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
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
		timestamps[record[0]] = &timestamp
	}
	return timestamps, nil
}
