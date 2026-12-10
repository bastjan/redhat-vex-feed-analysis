package main

import (
	"bufio"
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	_ "github.com/ncruces/go-sqlite3/driver"
)

var schema = `
create table if not exists documents(
	doc blob,
	id TEXT AS (json_extract(doc, '$.document.tracking.id')) STORED,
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

	index, err := os.Open("feed/index.txt")
	if err != nil {
		fmt.Println("Error opening index file:", err)
		return
	}
	defer index.Close()

	scanner := bufio.NewScanner(index)
	for scanner.Scan() {
		documentPath := scanner.Text()
		if !strings.HasPrefix(documentPath, "2026/") {
			continue
		}
		data, err := os.ReadFile(filepath.Join("feed", documentPath))
		if err != nil {
			fmt.Println("Error reading file:", err)
			return
		}
		if _, err := db.Exec("insert into documents(doc) values(jsonb(?))", data); err != nil {
			fmt.Println("Error inserting document:", err)
			return
		}
	}

	if err := scanner.Err(); err != nil {
		log.Fatal(err)
	}
}
