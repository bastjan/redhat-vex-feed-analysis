# RedHat VEX feed data Queries

## Ingestion

Download latest archive (`csaf_vex_*.tar.zst`) from https://security.access.redhat.com/data/csaf/v2/vex-feed/

Extract the archive using:

```bash
unzstd < csaf_vex_*.tar.zst| tar x -C feed
go run .
```

## Get all documents with a CVSS v3 baseScore greater than 9.0

```sql
.open feed.db;

SELECT
  d.id,
  d.title,
  d.cvss3_base_score
FROM documents AS d
WHERE d.cvss3_base_score > 9.0
  AND EXISTS (
    SELECT 1
    FROM jsonb_each(d.doc, '$.vulnerabilities') AS v,
         jsonb_each(v.value, '$.scores') AS s,
         jsonb_each(s.value, '$.products') AS p
    WHERE p.value LIKE 'openshift%'
  )
ORDER BY +d.id;
```

## Random shit

Sample OpenShift CVE: CVE-2026-140094
