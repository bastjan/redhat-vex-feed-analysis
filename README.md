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
  documents.id,
  documents.title,
  max(json_extract(scores.value, '$.cvss_v3.baseScore')) AS baseScore
FROM documents,
  json_each(json_extract(documents.doc, '$.vulnerabilities')) AS v,
  json_each(json_extract(v.value, '$.scores')) AS scores,
  json_each(json_extract(scores.value, '$.products')) AS scores_products
WHERE
  scores_products.value like 'openshift%'
GROUP BY
  documents.id, documents.title
HAVING
  max(json_extract(scores.value, '$.cvss_v3.baseScore')) > 9.0
;

```

## Random shit

Sample OpenShift CVE: CVE-2026-140094
