# Splunk smoke test with synthetic events

Generate the offline example using `python examples/render_sample.py reports/synthetic`. Open the generated Markdown and copy one template at a time into a Splunk search tab. Replace its first `index=*` line with the following fixture. Leave the rest of the template unchanged. Nothing needs to be indexed.

```spl
| makeresults count=4
| streamstats count AS fixture_id
| eval query=case(fixture_id=1,"mail.example.test",fixture_id=2,"unrelated.example.test",fixture_id=3,"child.mail.example.test",fixture_id=4,"notmail.example.test")
| eval src_ip="192.0.2.10", dest_ip=if(fixture_id=2,"192.0.2.42","192.0.2.100")
```

Expected `observed_domain` values, ignoring result order:

| Template | Expected domains |
| --- | --- |
| `domain_hunt` | `mail.example.test`, `child.mail.example.test` |
| `ip_hunt` | `unrelated.example.test` |
| `ioc_correlation` | All three above, excluding `notmail.example.test` |

These events check exact and suffix domain matches, IP-only matches, and OR behavior. For deployment, use a named index, a narrow time range, and the correct domain/IP field mappings. An IP match is a lead and may reflect shared infrastructure. This recipe has not been run against a live Splunk instance.
