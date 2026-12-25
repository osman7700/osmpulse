# Examples

Run these commands from the project root after installing OsmPulse.

## See report formats offline

```bash
python examples/render_sample.py reports/synthetic
```

The script uses fixed synthetic observations, does no DNS or HTTP, and needs no API key. It writes JSON, Markdown and a one-row CSV summary. The date and evidence are illustrative. To run it again, use a fresh directory: existing files are not overwritten.

## Review a short list of domains you manage

Copy `examples/domains.txt` to a private location and replace the placeholder names with exact names approved for your audit. The `.test` placeholders are not expected to resolve. From your terminal:

```bash
osmpulse --domains-file "$HOME/audit-domains.txt" --csv --out-dir "$HOME/osmpulse-reports"
```

Batch mode queries only your configured recursive DNS resolver and writes one set of files per name. Keep your list and reports out of source control.

## Check SPL behavior on synthetic events

See [Splunk smoke test](splunk-smoke-test.md). This is a manual validation recipe, not evidence that the templates have run on Splunk.
