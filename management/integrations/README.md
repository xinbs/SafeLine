# SafeLine observability integrations

## Grafana traffic overview

Run `python3 grafana/augment_access.py access.json > updated.json`, using the
existing provisioned access dashboard as input. Install the result under the
existing dashboard UID. The overview shares the access table filters and keeps
its request-detail links and query. Run the generator again when updating the
overview. Keep a copy of the original dashboard outside the provisioning path.

The block count uses the native event stream `app=safeline_block`. It supports
the site and client IP filters. Request paths and HTTP response status are
specific to the access-log panels.

### Global source map

Build the `geoaccess` command for the VictoriaLogs host and put a DB-IP City
Lite MMDB file at `/var/lib/safeline-geo/dbip.mmdb`. Install
`safeline-geoaccess.service` and `safeline-geoaccess.timer` and enable the
timer. The short-lived job uses a read-only memory map of the local file and
adds locations for public addresses seen in the past 30 days. Replace the MMDB
file atomically when updating it. IP addresses stay on the VictoriaLogs host.

Run `grafana/augment_access.py --geolocation access.json` to add the Geomap
panel. The map uses the latest available lookup for the selected access logs
and uses the same filters as the access table.
[IP Geolocation by DB-IP](https://db-ip.com/).

## Custom WAF block page

Set `SAFELINE_BLOCK_PAGE_FILE` on the management server to a writable
`custom_forbidden_page.html` inside a dedicated shared directory. Expose the
file at `/etc/nginx/forbidden_pages/custom_forbidden_page.html` to Tengine, by
placing it in that mount or using a symlink to a read-only shared mount. Keep
the stock default page in place. Apply the new tcontrollerd site template.

The console's block-page form changes the global title and message and can
restore the stock page. A WAF block keeps its HTTP 403 status. Editing and
restoring the page do not require reloading Tengine.

## Native block events

`victorialogs/install_blocks.py victorialogs/export_blocks.py` installs the
export timer and collector alongside the self-built stack. It uses the existing
PostgreSQL read-only user and inherits the authenticated TLS transport settings
from the running access collector. The event stream includes block metadata only.
The exporter can repeat an event key after a crash, so queries deduplicate by
`event_key`.

Provision `grafana/safeline-block-alerts.json` through Grafana. The rule
evaluates once a minute and fires at five distinct blocks against one site
within five minutes. Notification receivers are configured separately in Grafana.

## Optional request details for individual sites

The `http-audit` module is a socket-activated reverse proxy. Set
`SAFELINE_AUDIT_CONFIG` to the route file and `SAFELINE_AUDIT_LOG` to the
JSONL spool. The socket should be reachable only from the WAF. Configure the
WAF's IP in `SAFELINE_AUDIT_PEERS` when it connects over a non-loopback
address. Pass through the original Host and the trusted client IP at the WAF.

Example route file:

```json
{
  "audit.example.test:8443": {
    "origin": "https://app.example.test:5443",
    "tls_name": "app.example.test"
  }
}
```

Replace the file atomically and send the process SIGHUP. An invalid file
leaves the previous routes serving traffic. Route each selected site through the
proxy and preserve the WAF's correlation ID mapping to the proxy's
`X-Stock-Audit-Id` response header. When removing a route, restore its direct
origin in the WAF before removing the route from this file. Verify client flows
and log correlation in an isolated configuration before changing a live site.
