# bucket-hunter examples

Only check buckets/containers you own or are authorised to test.
bucket-hunter is read-only by design (HEAD/GET only, enforced in the
fetch layer) and checks names you give it — it does not enumerate or
brute-force bucket names.

## Commands

```bash
# S3 bucket (default provider)
bucket-hunter my-company-backups --provider s3

# S3 in a specific region, plus a known-object anonymous-read check
bucket-hunter my-company-backups --provider s3 --region eu-west-1 \
  --object backups/db.sql

# Google Cloud Storage
bucket-hunter my-company-backups --provider gcs

# Azure Blob (storage account + container; --account is required)
bucket-hunter my-container --provider azure --account mystorageacct

# Several names at once, JSON output, CI gate on medium-or-higher
bucket-hunter bucket-a bucket-b --provider s3 --json --fail-on medium
echo $?   # 0 = gate not tripped, 1 = tripped, 2 = usage error
```

Replace the placeholder names with your own. `targets.example.txt`
shows the one-name-per-line list format you can feed in with
`xargs -a examples/targets.example.txt bucket-hunter --provider s3`
(after editing it to your own bucket names).

## Example output

`example-output.json` is an **illustrative** JSON report showing the
exact output shape (tool, version, worst severity, per-target state,
findings with evidence/fix) for a hypothetical public-listing bucket.
It is not a scan of any real bucket. The main README's Demo section
shows the equivalent text report.
