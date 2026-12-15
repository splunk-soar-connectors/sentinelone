## Console access

Configure the SentinelOne management console URL and an API token with access
to the assets and operations used by your playbooks. HTTPS uses port 443 by
default. An HTTP console URL uses port 80.

## Threat ingestion

Scheduled polling continues from the saved legacy checkpoint when upgrading an
existing asset. The scheduled API page-size setting controls the records per
page. Scheduled polling follows all pages in the checkpoint window.

Poll Now uses the last 24 hours and stops after the requested number of distinct
containers. SentinelOne polling uses its own time window and ignores SOAR's
source ID, start time, end time, and artifact count controls.

## Export action results

The export actions return a SentinelOne download URL. Read the URL from
`action_result.data.*.url` in a playbook.

## Make request

Use a relative console path such as `/web/api/v2.1/accounts`. The connector
authenticates to the management console configured on the asset.

The action returns the HTTP status and response text, including vendor
error responses. Use the status code in playbook conditions. Setting either the
asset's certificate verification or the request's SSL verification to false
disables certificate verification for that request.
