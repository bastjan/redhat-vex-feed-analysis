# RedHat VEX feed data Queries

## Ingestion

Download latest archive (`csaf_vex_*.tar.zst`) from https://security.access.redhat.com/data/csaf/v2/vex-feed/

Extract the archive using:

```bash
unzstd < csaf_vex_*.tar.zst| tar x -C feed
go run .
```

## Automated ingestion (Kubernetes)

Apply [k8s/cronjob.yaml](k8s/cronjob.yaml) to create a CronJob that ingests the Red Hat VEX feed at 07:00 and 13:00 Europe/Zurich time, Monday through Friday. It uses the `ghcr.io/bastjan/redhat-vex-feed-analysis:main` image and stores the SQLite database on a 50 Gi persistent volume claim.

```bash
kubectl apply -f k8s/cronjob.yaml
```

The cluster must have a default StorageClass capable of provisioning a `ReadWriteOnce` volume. Ensure the GHCR package is pullable by the cluster, or configure an image pull secret on the CronJob pod template.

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
