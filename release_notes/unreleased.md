**Unreleased**

* Migrated the SentinelOne connector to the Splunk SOAR SDK with Python 3.13. Added the `make request` action for the configured SentinelOne console.
* **Breaking change for export playbooks.** The `export threat timeline`, `export mitigation report`, and `export threats` actions now return `{"data": [{"url": "https://..."}]}`. Update playbooks and custom consumers that read the scalar at `action_result.data.*` or the previously advertised path `action_result.data.*.data.*.url` to use `action_result.data.*.url`.
* Corrected the advertised hash reputation path to `action_result.data.*.data.rank`. Firewall list datapaths now end in `.*` for individual values, such as `action_result.data.*.data.*.application.values.*`. For firewall location properties, use paths such as `action_result.data.*.data.*.location.values.*.id`. For individual detection engines, use `action_result.data.*.data.*.threatInfo.engines.*`.
* The threat timeline schema now advertises `activityType` as numeric and `siteId` as a string. Download from Cloud now advertises the single download object at `action_result.data.*.data`. Select `fileName` and `downloadUrl` directly under that path. These schema corrections preserve the SentinelOne response values in action results.
* The `get file` and `fetch threat file` password inputs are masked. The `get file` result no longer includes the archive password in its summary. Playbooks that need to open an archive should use their original password source.
* Result tables use SDK column layouts. Execution status remains available at `action_result.status`.
* Poll Now honors the maximum container count. The scheduled setting is labeled as the SentinelOne API page size.
* Fetch firewall logs is classified as a write action because it requests that endpoint logging and console reporting be enabled.
* File fetches reject multiple candidate archives and skip known stale results. Mitigation report export uses the first available report.
* Successful site writes are reported if a later blocklist write fails. Vendor error codes and redacted messages are available in failed results.
