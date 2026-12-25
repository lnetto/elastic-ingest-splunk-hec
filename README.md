# elastic-ingest-splunk-hec

An Elasticsearch plugin that speaks **Splunk's HTTP Event Collector (HEC)** API. Anything that sends to Splunk HEC
(OpenTelemetry Collector, Fluent Bit, Vector, Splunk logging libraries, scripts) can point at Elasticsearch unchanged.

> **Community project**, not an official Elastic product, and not affiliated with or endorsed by Splunk. Each zip
> works with exactly one Elasticsearch version. Splunk is a trademark of Splunk LLC; Elastic and Elasticsearch are
> trademarks of Elasticsearch B.V.

```mermaid
flowchart LR
  S["HEC client<br/>OTel, Fluent Bit, curl"] -->|"POST /services/collector<br/>Authorization: Splunk token"| P
  subgraph ES["Elasticsearch"]
    P["ingest-splunk-hec<br/>checks the token, splits the batch,<br/>one document per event"] --> D
    subgraph D["logs-splunk.hec@default-pipeline (managed)"]
      direction TB
      G["global@custom"] --> L["logs@custom"] --> C["logs-splunk.hec@custom<br/><b>your processors</b>"]
    end
    D --> T[("logs-splunk.hec-default")]
  end
```

The `@custom` pipelines run only if they exist; yours is where parsing goes.

## Install

Download the zip for your Elasticsearch version from [Releases](../../releases/latest).

* **Self-managed:** `bin/elasticsearch-plugin install file:///path/to/ingest-splunk-hec-<version>-es<es>.zip` on every node, then a rolling restart.
* **Elastic Cloud:** Extensions → create a *plugin* extension with the zip, then enable it on the deployment.

## Set up

Let HEC requests reach the plugin (user settings or `elasticsearch.yml`). The role is built in and has no privileges:

```yaml
xpack.security.authc.anonymous.username: splunk_anonymous
xpack.security.authc.anonymous.roles: splunk_hec_anonymous
xpack.security.authc.anonymous.authz_exception: false
```

Give the plugin a key to write with, and store its `encoded` value in the keystore as `splunk_hec.api_key`
(Cloud: Security → Elasticsearch keystore), then `POST _nodes/reload_secure_settings`:

```
POST _security/api_key
{"name":"splunk-hec","role_descriptors":{"writer":{"indices":[{"names":["logs-splunk.hec-*"],"privileges":["create_doc","auto_configure"]}]}}}
```

The key can write to the plugin's own streams and nothing else. If you change `splunk_hec.target`, give the key
the new target's pattern, as narrow as the target: with a `{sourcetype}` or `{index}` placeholder, anyone who
holds a token chooses the stream, and creates new ones, wherever the key allows.

Create a token, or keep the one your senders already use with Splunk: Elasticsearch stores only its SHA-256, and
the name becomes `splunk.token_name`. A token must be random, a UUID as below
(122 random bits) or longer, never a word or a phrase: its SHA-256 is kept in the cluster state, and a
guessable token can be found from it by anyone who gets to read it.

```bash
TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())"); printf %s "$TOKEN" | sha256sum
printf %s "$SPLUNK_TOKEN" | sha256sum                   # the token your senders already have
```

```
PUT _cluster/settings
{"persistent":{"splunk_hec.token_sha256":["my-app=<sha256>"]}}
```

## Test it

```bash
H=https://<elasticsearch-endpoint>/services/collector; J='Content-Type: application/json'

curl -s $H/health                                                       # {"text":"HEC is healthy","code":17}
curl -s $H/event -H "Authorization: Splunk $TOKEN" -H "$J" \
  -d '{"time":1760000000,"host":"web01","sourcetype":"app:log","event":"user login ok"}'     # {"text":"Success","code":0}
curl -s $H/event -H "Authorization: Splunk $TOKEN" -H "$J" \
  -d '{"event":"first"}{"event":"second"}'                              # a batch: two documents
curl -s "$H/raw?sourcetype=syslog" -H "Authorization: Splunk $TOKEN" -H "$J" \
  --data-binary $'line one\nline two'                                   # raw: one document per line
```

```esql
FROM logs-splunk.hec-default | KEEP @timestamp, splunk.sourcetype, message | SORT @timestamp DESC | LIMIT 10
```

Send `Content-Type: application/json` or none: Elasticsearch rejects `text/plain` and `curl -d`'s default
form type (406) before the plugin sees the request.

## Documents

Events land in `logs-splunk.hec-default`. By default the plugin parses nothing: an `/event` event's `message` is
its JSON exactly as sent, a `/raw` line is the line, `@timestamp` is the arrival time, and `splunk.host`,
`.source`, `.sourcetype`, `.index` come from the query string (else Splunk's defaults). Parse in the
`logs-splunk.hec@custom` ingest pipeline, which the plugin's default pipeline calls for every event.

`event.ingested` is when Elasticsearch received the event. `agent.type` and `agent.version` name the sender, from its User-Agent (`Fluent-Bit/3.2.1`); they are absent when
it sends none or no name. `event.module: splunk_hec` says this plugin received the event.

With `envelope: unwrap`, indexed fields go to `splunk.fields`, one `flattened` field however many keys senders
use: query `splunk.fields.env: prod` in KQL or a `term` query. ES|QL returns it as one JSON column; filter with
`WHERE QSTR("splunk.fields.env:prod")`, or read a key with `JSON_EXTRACT(_source, "splunk.fields.env")` after
`FROM … METADATA _source`. A metric event (`"event":"metric"`) becomes one document per measurement, with
`metric.name` and `metric.value`; one with more than 1,000 measurements is refused with code 15 and its number.

## Settings

| setting | default | |
|---|---|---|
| `splunk_hec.token_sha256` | — | allowed tokens, `name=<sha256>`, or `name=<sha256>:<pattern>\|<pattern>` to limit where one writes (see Security); each `PUT` replaces the list |
| `splunk_hec.trusted_proxies` | — | IP addresses and CIDR ranges of the proxies whose `X-Forwarded-For` is believed (see Security) |
| `splunk_hec.target` | `logs-splunk.hec-default` | data stream; `{sourcetype}` / `{index}` placeholders |
| `splunk_hec.envelope` | `keep` | `unwrap`: the plugin unwraps events itself (time, host, source, sourcetype, index, fields) |
| `splunk_hec.metadata` | `minimal` | `full`: also record request details (id, node, sender address, user agent) |
| `splunk_hec.ack` | `false` | indexer acknowledgment: requests with a channel (a GUID) get an `ackId` |
| `splunk_hec.query_string_auth` | `false` | accept `?token=` |
| `splunk_hec.api_key` | — | keystore; the identity events are indexed as |

All but the keystore entry are cluster settings: change one at any time, no restart.

The plugin's index template (flattened `splunk.fields`, the default pipeline) covers `logs-splunk.hec-*`. For one
stream per sourcetype keep it by putting the placeholder in the namespace, `logs-splunk.hec-{sourcetype}`. A
target outside `logs-splunk.hec-*`, such as `logs-splunk.{sourcetype}-default`, gets Elasticsearch's built-in
`logs` template instead, and of the `@custom` pipelines only `logs@custom` runs. The key from Set up covers
`logs-splunk.hec-*`; such a target needs `logs-splunk.*-default` in the key's `names`, and the one below
`logs-myapp-default`.

An event Elasticsearch rejects (your pipeline fails, a mapping conflict) is answered `Success` like Splunk's
indexed events and lands in the stream's failure store, `logs-splunk.hec-default::failures` (on by default for
`logs-*-*`); with the failure store off, the sender gets code 6 with the event's number.

```
PUT _cluster/settings
{"persistent":{"splunk_hec.target":"logs-myapp-default"}}

# back to the default
PUT _cluster/settings
{"persistent":{"splunk_hec.target":null}}
```

`GET _cluster/settings?include_defaults&filter_path=*.splunk_hec*` shows them, all but `splunk_hec.token_sha256`.

## Security

* **Token fingerprints are not shown.** `splunk_hec.token_sha256` is left out of the cluster settings, node info
  and cluster state APIs, and an update is logged without its values; only the answer to the `PUT` that sets it
  repeats what was sent. Keep your own record of the list: each `PUT` replaces all of it.
* **A token can be limited to some destinations.** After the fingerprint, `:` and one or more index patterns
  (`*` wildcards) separated by `|`: `"web=<sha256>:logs-splunk.hec-web*|logs-web-default"`. The patterns are matched
  against the data stream an event would be written to, which is `splunk_hec.target` with `{sourcetype}` and
  `{index}` filled in (lowercase, other characters as `_`: sourcetype `Web:Access` is `web_access`). An event bound
  elsewhere is refused with Splunk's code 7, `Incorrect index`, and its number; like any bad event it ends the
  batch, and the events before it are indexed. An entry without a scope writes wherever the plugin's key can. A
  scope narrows what one token can do; the key from Set up is still the outer limit.
* **`X-Forwarded-For` is ignored** unless the request comes from an address in `splunk_hec.trusted_proxies`, since
  any sender can write that header. The sender's address (`splunk.host` when an event names no host, and
  `network.forwarded_ip` with `metadata: full`) is then the right-most entry that is not itself a trusted proxy;
  otherwise it is the address that connected to Elasticsearch.

```
PUT _cluster/settings
{"persistent":{"splunk_hec.trusted_proxies":["10.0.0.0/8","192.0.2.10"]}}
```

### Upgrading from 0.6.7

`X-Forwarded-For` was believed from any client; it is now ignored until `splunk_hec.trusted_proxies` is set. Behind
a proxy or load balancer (Elastic Cloud included), the sender's address becomes the proxy's until you list the
proxy's addresses there, and `splunk.request.x_forwarded_for` is no longer recorded for other peers. Existing
`splunk_hec.token_sha256` entries work unchanged, but the settings APIs no longer show them.

## Compatibility with Splunk

`compat/` replays 69 edge-case requests against any HEC endpoint and diffs the answers with Splunk's: what
matches and what doesn't is in [compat/README.md](compat/README.md).

## Build

```bash
./build-plugin.sh                     # Elasticsearch 9.5.4 -> dist/ (Docker only; runs the tests)
ES_VERSION=9.5.5 ./build-plugin.sh
```
