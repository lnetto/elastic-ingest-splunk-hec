#!/usr/bin/env bash
# End-to-end test: the plugin in a real Elasticsearch, for every supported version, next to a real Splunk.
#   e2e/run.sh                 every release from minEsVersion on, with the published zips
#   e2e/run.sh --local 9.6.0   one version, built from this checkout
#   SPLUNK_VERSION=10.6.2.5    the splunk/splunk image tag to compare with (default below)
# Sets Elasticsearch up exactly as the README says (anonymous user, API key in the keystore, token
# fingerprint), runs the README's "Test it" requests and checks the documents they make, then the settings
# the README documents, then replays compat/hec_compat.py against Splunk (once) and the plugin (per version)
# and checks that the two differ exactly as e2e/compat-expected-diff.txt says. Needs Docker, jq, python3, gh.
ZIP_PREFIX=ingest-splunk-hec
source "$(dirname "$0")/lib.sh"

SPLUNK_PASSWORD=e2e-splunk-pw1
export SPLUNK_PASSWORD SPLUNK_VERSION=${SPLUNK_VERSION:-10.6.2.5}
COMPAT="$REPO_DIR/compat/hec_compat.py"
# What hec_compat.py's diff between Splunk and the plugin must print, normalized (see compat_diff_check).
# To regenerate it after a deliberate change of behaviour (or of Splunk):
#   E2E_WRITE_EXPECTED=1 e2e/run.sh 9.6.0
# writes it from that run's diff; then read every block against compat/README.md "Where the plugin differs"
# (and keep the '#' notes saying which bullet each block is) before committing it.
EXPECTED_DIFF="$E2E_DIR/compat-expected-diff.txt"

uuid() { cat /proc/sys/kernel/random/uuid; }
sha256() { printf %s "$1" | sha256sum | cut -d' ' -f1; }

# README text: the line after a line that is exactly $1 (the body of a Dev Tools request)
readme_body() { awk -v r="$1" 'hit {print; exit} $0 == r {hit=1}' "$REPO_DIR/README.md"; }

# --- Splunk ------------------------------------------------------------------------------------

backends_up() {
  CUR_VERSION=splunk
  log "Splunk $SPLUNK_VERSION"
  compose up -d splunk >/dev/null 2>&1 || compose up -d splunk
  SPLUNK_MGMT="https://127.0.0.1:$(compose port splunk 8089 | cut -d: -f2)"
  SPLUNK_HEC="https://127.0.0.1:$(compose port splunk 8088 | cut -d: -f2)"
  local i
  # the image's own health check (ansible done, splunkd answering); it takes one to a few minutes
  for i in $(seq 1 120); do
    compose exec -T splunk /sbin/checkstate.sh >/dev/null 2>&1 \
      && [ "$(curl -sk -o /dev/null -w '%{http_code}' -u "admin:$SPLUNK_PASSWORD" "$SPLUNK_MGMT/services/server/info")" = 200 ] && break
    sleep 5
  done
  [ "$i" -lt 120 ] || { echo "Splunk did not come up:" >&2; compose logs --tail 40 splunk >&2; exit 1; }
  log "  Splunk up after $((i * 5))s"

  # an index the compat case index_allowed writes to; a token like the README's, and one with useACK
  sp /services/data/indexes -d name=rea >/dev/null
  SPLUNK_TOKEN=$(uuid) SPLUNK_ACK_TOKEN=$(uuid)
  sp /servicesNS/nobody/splunk_httpinput/data/inputs/http -d name=my-app -d token="$SPLUNK_TOKEN" -d index=main -d indexes=main,rea >/dev/null
  sp /servicesNS/nobody/splunk_httpinput/data/inputs/http -d name=my-app-ack -d token="$SPLUNK_ACK_TOKEN" -d index=main -d indexes=main,rea -d useACK=1 >/dev/null
  sp /servicesNS/nobody/splunk_httpinput/data/inputs/http/http -d disabled=0 >/dev/null
  local r=""
  for i in $(seq 1 30); do
    r=$(curl -sk "$SPLUNK_HEC/services/collector/event" -H "Authorization: Splunk $SPLUNK_TOKEN" -d '{"event":"e2e ready"}')
    [ "$(jq -r .code <<<"$r" 2>/dev/null)" = 0 ] && break
    sleep 2
  done
  check "Splunk HEC takes events" '{"text":"Success","code":0}' "$r"

  # the compat matrix against Splunk, once per run; each ES version is compared with it
  python3 -I "$COMPAT" run --label splunk --url "$SPLUNK_HEC" --token "$SPLUNK_TOKEN" --ack-token "$SPLUNK_ACK_TOKEN" \
    --count splunk --mgmt "$SPLUNK_MGMT" --auth "admin:$SPLUNK_PASSWORD" --settle 15 --out "$OUT/compat-splunk.json" >/dev/null
  check "compat run against Splunk" "69" "$(jq '.cases | length' "$OUT/compat-splunk.json" 2>/dev/null)"
  # Splunk's answers (status, body, events indexed) are those the committed reference recorded
  check "Splunk $SPLUNK_VERSION answers as compat/splunk-10.0.8.json" "" "$(python3 -I - "$REPO_DIR/compat/splunk-10.0.8.json" "$OUT/compat-splunk.json" <<'EOF'
import json, sys
a, b = (json.load(open(f))["cases"] for f in sys.argv[1:3])
v = lambda c: (c.get("status"), c.get("body"), sorted(c.get("indexed", {}).values()))
print(" ".join(k for k in sorted(set(a) | set(b)) if v(a.get(k, {})) != v(b.get(k, {}))))
EOF
)"
}

sp() { curl -sk -u "admin:$SPLUNK_PASSWORD" "$SPLUNK_MGMT$1" -d output_mode=json "${@:2}"; }

# --- the plugin --------------------------------------------------------------------------------

# hec <path> [curl args...]: a HEC request with the token and a JSON content type; prints "<http status> <body>"
# (HEC_AUTH= hec ...: no Authorization header)
hec() {
  local p=$1; shift
  local auth=(-H "Authorization: ${HEC_AUTH-Splunk $TOKEN}"); [ -n "${HEC_AUTH-x}" ] || auth=()
  local out; out=$(curl -s -w '\n%{http_code}' "$ES_URL/services/collector$p" "${auth[@]}" -H 'Content-Type: application/json' "$@")
  printf '%s %s\n' "$(tail -n1 <<<"$out")" "$(sed '$d' <<<"$out")"
}

# every document of a data stream (or pattern), oldest first, as a JSON array of _source
docs() {
  es POST "/${1:-logs-splunk.hec-default}/_refresh" >/dev/null
  es POST "/${1:-logs-splunk.hec-default}/_search" '{"size":1000,"sort":[{"@timestamp":"asc"}],"query":{"match_all":{}}}' | jq -c '[.hits.hits[]._source]'
}
# the one document whose message is exactly $1: prints it, or "none" / "N documents"
doc() {
  local d; d=$(docs "${2:-}" | jq -c --arg m "$1" '[.[] | select(.message == $m)] | if length == 1 then .[0] elif length == 0 then "none" else "\(length) documents" end')
  printf '%s\n' "$d"
}
failures() { docs 'logs-splunk.hec-default::failures'; }
set_setting() { es PUT /_cluster/settings "{\"persistent\":{$1}}" | jq -r '.acknowledged // .'; }

test_version() {
  local v=$1 r d
  es_up || return 1
  check "plugin installed" "$ZIP_PREFIX" "$(es GET '/_cat/plugins?h=component' | sort -u | grep -x "$ZIP_PREFIX" || true)"
  H="$ES_URL/services/collector"

  # --- README "Set up" ---
  check "health before the API key is set: busy" '503 {"text":"Server is busy","code":9}' "$(TOKEN= hec /health)"
  local key
  # es_up waits for yellow only: right after it, security can still answer 500 ("role retrieval had one or
  # more failures") while its index starts, so retry for a while
  local i resp=""
  for i in $(seq 1 30); do
    resp=$(es POST /_security/api_key "$(readme_body 'POST _security/api_key')")
    key=$(jq -r '.encoded // empty' <<<"$resp" 2>/dev/null)
    [ -n "$key" ] && break
    sleep 2
  done
  check "README API key created" "~^[A-Za-z0-9+/=]{20,}$" "${key:-$(err <<<"$resp")}"
  compose exec -T es bin/elasticsearch-keystore add -x -f splunk_hec.api_key <<<"$key" >/dev/null 2>&1
  check "keystore has splunk_hec.api_key" "splunk_hec.api_key" "$(compose exec -T es bin/elasticsearch-keystore list 2>/dev/null | tr -d '\r' | grep -x splunk_hec.api_key)"
  check "reload_secure_settings" "1/0" "$(es POST /_nodes/reload_secure_settings | jq -r '"\(._nodes.successful)/\(._nodes.failed)"')"
  TOKEN=$(uuid)
  check "README token setting" "true" "$(es PUT /_cluster/settings "$(readme_body 'PUT _cluster/settings' | sed "s/<sha256>/$(sha256 "$TOKEN")/")" | jq -r '.acknowledged // .')"
  # README "Security": the setting is filtered, so neither its name nor the fingerprint comes back
  check "token fingerprints are not in the cluster settings API" "" \
    "$(es GET '/_cluster/settings?include_defaults&flat_settings' | grep -o "token_sha256\|$(sha256 "$TOKEN")" | sort -u | paste -sd' ')"
  check "token fingerprints are not in the cluster state API" "" \
    "$(es GET '/_cluster/state/metadata' | grep -o "splunk_hec\.token_sha256\|$(sha256 "$TOKEN")" | sort -u | paste -sd' ')"

  # --- README "Test it", run as written: each curl, its answer against the README's comment where it gives one ---
  local t0; t0=$(date -u +%FT%T.%3NZ)
  local cmd want got n=0
  while IFS= read -r line; do
    cmd=$(sed 's/[[:space:]]*# .*$//' <<<"$line"); want=$(sed -n 's/^.*[[:space:]]# \({.*}\)[[:space:]]*$/\1/p' <<<"$line")
    n=$((n + 1))
    got=$(H=$H J='Content-Type: application/json' TOKEN=$TOKEN bash -c "$cmd")
    check "README Test it #$n answers ${want:-Success}" "${want:-{\"text\":\"Success\",\"code\":0\}}" "$got"
  done < <(awk '/^## Test it/ {s=1} s && /^```bash/ {b=1; next} b && /^```/ {exit} b' "$REPO_DIR/README.md" \
           | sed -e ':a' -e '/\\$/N; s/\\\n//; ta' | grep '^curl ')
  check "README Test it has 4 requests" "4" "$n"

  # documents (README "Documents"): keep envelope, so message is the event's JSON exactly as sent
  local curlv; curlv=$(curl --version | awk 'NR==1 {print $2}')
  d=$(doc '{"time":1760000000,"host":"web01","sourcetype":"app:log","event":"user login ok"}')
  check "single event: one document, message is the JSON as sent" "~^\{" "$d"
  local ts; ts=$(jq -r '."@timestamp"' <<<"$d" 2>/dev/null)
  # the arrival time (not the event's 2025 time): between sending and now, give or take a few seconds of clock rounding
  check "single event: @timestamp is the arrival time" "true" \
    "$(ms=$(date -d "$ts" +%s%3N 2>/dev/null) && [ "$ms" -ge $(( $(date -d "$t0" +%s%3N) - 5000 )) ] && [ "$ms" -le $(( $(date +%s%3N) + 5000 )) ] \
       && echo true || echo "false: @timestamp $ts, sent at $t0")"
  check "single event: no splunk.time (envelope keep)" "null" "$(jq -c '.splunk.time' <<<"$d")"
  check "single event: splunk.sourcetype default" "httpevent" "$(jq -r '.splunk.sourcetype' <<<"$d")"
  check "single event: splunk.source default http:<token name>" "http:my-app" "$(jq -r '.splunk.source' <<<"$d")"
  check "single event: splunk.host is the sender's address" "~^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$" "$(jq -r '.splunk.host' <<<"$d")"
  check "single event: no splunk.index" "null" "$(jq -c '.splunk.index' <<<"$d")"
  check "single event: splunk.token_name" "my-app" "$(jq -r '.splunk.token_name' <<<"$d")"
  check "single event: event.module" "splunk_hec" "$(jq -r '.event.module' <<<"$d")"
  check "single event: event.ingested is set" "~^20[0-9]{2}-" "$(jq -r '.event.ingested' <<<"$d")"
  check "single event: agent from curl's User-Agent" "curl $curlv" "$(jq -r '"\(.agent.type) \(.agent.version)"' <<<"$d")"
  check "single event: no request details (metadata minimal)" "null null" "$(jq -c '[.splunk.request, .user_agent] | map(tostring) | join(" ")' -r <<<"$d")"
  check "batch: first" '{"event":"first"}' "$(doc '{"event":"first"}' | jq -r .message)"
  check "batch: second" '{"event":"second"}' "$(doc '{"event":"second"}' | jq -r .message)"
  check "raw: one document per line" "syslog raw|syslog raw" \
    "$(for m in 'line one' 'line two'; do doc "$m" | jq -r '"\(.splunk.sourcetype) \(.splunk.hec.endpoint)"'; done | paste -sd'|')"
  r=$(esql "$(awk '/^```esql/ {b=1; next} b && /^```/ {exit} b' "$REPO_DIR/README.md")")
  check "README ES|QL query: columns" "@timestamp splunk.sourcetype message" "$(jq -r '[.columns[].name] | join(" ")' <<<"$r")$(err <<<"$r")"
  check "README ES|QL query: the 5 events" "5" "$(rows <<<"$r")"

  # User-Agent: name and version; none without one
  hec /event -A 'Fluent-Bit/3.2.1' -d '{"event":"e2e-ua-fluentbit"}' >/dev/null
  hec /event -H 'User-Agent:' -d '{"event":"e2e-ua-none"}' >/dev/null
  check "agent from User-Agent Fluent-Bit/3.2.1" "Fluent-Bit 3.2.1" "$(doc '{"event":"e2e-ua-fluentbit"}' | jq -r '"\(.agent.type) \(.agent.version)"')"
  check "no User-Agent: no agent" "null" "$(doc '{"event":"e2e-ua-none"}' | jq -c .agent)"

  # Content-Type (README "Test it"): application/json or none; text/plain and curl -d's form type get 406
  check "Content-Type text/plain: 406" "406" "$(curl -s -o /dev/null -w '%{http_code}' "$H/event" -H "Authorization: Splunk $TOKEN" -H 'Content-Type: text/plain' -d '{"event":"e2e-ct"}')"
  check "curl -d form type: 406" "406" "$(curl -s -o /dev/null -w '%{http_code}' "$H/event" -H "Authorization: Splunk $TOKEN" -d '{"event":"e2e-ct"}')"
  check "no Content-Type: accepted" '200 {"text":"Success","code":0}' "$(hec /event -H 'Content-Type:' -d '{"event":"e2e-no-ct"}')"

  # --- envelope: unwrap (README "Documents") ---
  check "envelope unwrap" "true" "$(set_setting '"splunk_hec.envelope":"unwrap"')"
  # with the README's own single event
  hec /event -d '{"time":1760000000,"host":"web01","sourcetype":"app:log","event":"user login ok"}' >/dev/null
  d=$(doc 'user login ok')
  check "unwrap: @timestamp from time" "2025-10-09T08:53:20Z" "$(jq -r '."@timestamp"' <<<"$d" | sed 's/\.000Z$/Z/')"
  check "unwrap: host, sourcetype from the event" "web01 app:log http:my-app" "$(jq -r '"\(.splunk.host) \(.splunk.sourcetype) \(.splunk.source)"' <<<"$d")"
  hec /event -d '{"event":"e2e-fields","index":"e2e_idx","fields":{"env":"prod","n":3}}' >/dev/null
  d=$(doc e2e-fields)
  check "unwrap: splunk.index" "e2e_idx" "$(jq -r .splunk.index <<<"$d")"
  check "unwrap: splunk.fields" '{"env":"prod","n":3}' "$(jq -c .splunk.fields <<<"$d")"
  check "splunk.fields is flattened" "flattened" "$(es GET '/logs-splunk.hec-default/_mapping/field/splunk.fields' | jq -r '[.[].mappings[].mapping[].type][0]')"
  check "term query splunk.fields.env: prod" "1" "$(es POST /logs-splunk.hec-default/_search '{"query":{"term":{"splunk.fields.env":"prod"}}}' | jq '.hits.total.value')"
  r=$(esql 'FROM logs-splunk.hec-default | WHERE QSTR("splunk.fields.env:prod") | KEEP message')
  check "ES|QL QSTR(splunk.fields.env:prod)" "e2e-fields" "$(col message <<<"$r")$(err <<<"$r")"
  r=$(esql 'FROM logs-splunk.hec-default METADATA _source | WHERE QSTR("splunk.fields.env:prod") | EVAL env = JSON_EXTRACT(_source, "splunk.fields.env") | KEEP env')
  check "ES|QL JSON_EXTRACT(_source, splunk.fields.env)" "prod" "$(col env <<<"$r")$(err <<<"$r")"
  hec '/event?host=qhost&source=qsrc&sourcetype=qst&index=qidx' -d '{"event":"e2e-qs-default"}{"event":"e2e-qs-own","host":"own","sourcetype":"ownst"}' >/dev/null
  check "unwrap: query string gives the defaults" "qhost qsrc qst qidx" "$(doc e2e-qs-default | jq -r '"\(.splunk.host) \(.splunk.source) \(.splunk.sourcetype) \(.splunk.index)"')"
  check "unwrap: the event's own values win" "own qsrc ownst" "$(doc e2e-qs-own | jq -r '"\(.splunk.host) \(.splunk.source) \(.splunk.sourcetype)"')"

  # time rules (compat/README.md "As Splunk does" / "Where the plugin differs") that hec_compat.py doesn't send
  local name body wantr wantt
  while IFS='|' read -r name body wantr wantt; do
    [ -n "$name" ] || continue
    got=$(hec /event -d "$body")
    check "time $name: answer" "$wantr" "$got"
    if [ "$wantt" = none ]; then
      check "time $name: not in the stream" '"none"' "$(doc "e2e-time-$name")"
    elif [ "$wantt" != - ]; then
      check "time $name: @timestamp" "$wantt" "$(doc "e2e-time-$name" | jq -r '."@timestamp"')"
    fi
  done <<'EOF'
millis|{"event":"e2e-time-millis","time":1760000000123}|200 {"text":"Success","code":0}|2025-10-09T08:53:20.123Z
micros|{"event":"e2e-time-micros","time":1760000000123456}|200 {"text":"Success","code":0}|2025-10-09T08:53:20.123456Z
nanos|{"event":"e2e-time-nanos","time":"1760000000123456789"}|200 {"text":"Success","code":0}|2025-10-09T08:53:20.123457Z
leading-zeros|{"event":"e2e-time-leading-zeros","time":"001760000000123"}|200 {"text":"Success","code":0}|2025-10-09T08:53:20.123Z
half-second|{"event":"e2e-time-half-second","time":".5"}|200 {"text":"Success","code":0}|1970-01-01T00:00:00.500Z
exponent-number|{"event":"e2e-time-exponent-number","time":1.76e9}|200 {"text":"Success","code":0}|2025-10-09T08:53:20Z
huge-decimal|{"event":"e2e-time-huge-decimal","time":"1760000000123456.7"}|400 {"text":"Error in handling indexed fields","code":15,"invalid-event-number":0}|-
year-57742|{"event":"e2e-time-year-57742","time":1760000000123.0}|200 {"text":"Success","code":0}|none
negative-zero|{"event":"e2e-time-negative-zero","time":"-0"}|400 {"text":"Error in handling indexed fields","code":15,"invalid-event-number":0}|-
exponent-string|{"event":"e2e-time-exponent-string","time":"1.76e9"}|400 {"text":"Error in handling indexed fields","code":15,"invalid-event-number":0}|-
spaces|{"event":"e2e-time-spaces","time":" 1760000000"}|400 {"text":"Error in handling indexed fields","code":15,"invalid-event-number":0}|-
empty|{"event":"e2e-time-empty","time":""}|400 {"text":"Error in handling indexed fields","code":15,"invalid-event-number":0}|-
null|{"event":"e2e-time-null","time":null}|400 {"text":"Invalid data format","code":6,"invalid-event-number":0}|-
true|{"event":"e2e-time-true","time":true}|400 {"text":"Invalid data format","code":6,"invalid-event-number":0}|-
object|{"event":"e2e-time-object","time":{}}|400 {"text":"Invalid data format","code":6,"invalid-event-number":0}|-
array|{"event":"e2e-time-array","time":[]}|400 {"text":"Invalid data format","code":6,"invalid-event-number":0}|-
leading-zero-number|{"event":"e2e-time-leading-zero-number","time":01}|400 {"text":"Invalid data format","code":6,"invalid-event-number":0}|-
trailing-dot-number|{"event":"e2e-time-trailing-dot-number","time":1.}|400 {"text":"Invalid data format","code":6,"invalid-event-number":0}|-
leading-dot-number|{"event":"e2e-time-leading-dot-number","time":.5}|400 {"text":"Invalid data format","code":6,"invalid-event-number":0}|-
double-zero-number|{"event":"e2e-time-double-zero-number","time":00}|400 {"text":"Invalid data format","code":6,"invalid-event-number":0}|-
EOF
  # year 57742 is rejected by Elasticsearch and goes to the failure store
  check "time 1760000000123.0 (year 57742) is in the failure store" "1" \
    "$(failures | jq '[.[] | select(.document.source.message == "e2e-time-year-57742")] | length')"
  check "raw ?time= millis" '200 {"text":"Success","code":0}' "$(hec '/raw?time=1760000000123' --data-binary 'e2e-raw-time')"
  check "raw ?time= millis: @timestamp" "2025-10-09T08:53:20.123Z" "$(doc e2e-raw-time | jq -r '."@timestamp"')"
  check "raw ?time=-0: code 15" '400 {"text":"Error in handling indexed fields","code":15,"invalid-event-number":0}' "$(hec '/raw?time=-0' --data-binary 'e2e-raw-badtime')"

  # batches (compat/README.md "As Splunk does" / "Where the plugin differs")
  check "array a,b,{bad: code 6 event 2" '400 {"text":"Invalid data format","code":6,"invalid-event-number":2}' \
    "$(hec /event -d '[{"event":"e2e-arr1-a"},{"event":"e2e-arr1-b"},{"event":')"
  check "array a,b,{bad: a and b indexed" "1 1" "$(for m in e2e-arr1-a e2e-arr1-b; do docs | jq --arg m "$m" '[.[] | select(.message == $m)] | length'; done | paste -sd' ')"
  check "array [a,b]{bad: code 6 event 2" '400 {"text":"Invalid data format","code":6,"invalid-event-number":2}' \
    "$(hec /event -d '[{"event":"e2e-arr2-a"},{"event":"e2e-arr2-b"}]{"event":')"
  check "array [a,b]{bad: a and b indexed" "1 1" "$(for m in e2e-arr2-a e2e-arr2-b; do docs | jq --arg m "$m" '[.[] | select(.message == $m)] | length'; done | paste -sd' ')"
  check "array [a,{x},c]: code 12 event 1" '400 {"text":"Event field is required","code":12,"invalid-event-number":1}' \
    "$(hec /event -d '[{"event":"e2e-arr3-a"},{"x":1},{"event":"e2e-arr3-c"}]')"
  check "array [a,{x},c]: a indexed, c not" "1 0" "$(for m in e2e-arr3-a e2e-arr3-c; do docs | jq --arg m "$m" '[.[] | select(.message == $m)] | length'; done | paste -sd' ')"

  # --- the compat matrix (README "Compatibility with Splunk"): unwrap and ack, as compat/README.md compares ---
  check "ack on (envelope still unwrap)" "true" "$(set_setting '"splunk_hec.ack":true')"
  python3 -I "$COMPAT" run --label plugin --url "$ES_URL" --token "$TOKEN" --ack-token "$TOKEN" \
    --count es --es "$ES_URL" --auth "elastic:$ES_PASSWORD" --out "$OUT/compat-es-$v.json" >/dev/null
  check "compat run against the plugin" "69" "$(jq '.cases | length' "$OUT/compat-es-$v.json" 2>/dev/null)"
  python3 -I "$COMPAT" diff "$OUT/compat-splunk.json" "$OUT/compat-es-$v.json" >"$OUT/compat-diff-$v.txt"
  compat_diff_check "$OUT/compat-diff-$v.txt"


  # --- ack (README "Settings"), still on ---
  local ch; ch=$(uuid)
  r=$(hec /event -H "X-Splunk-Request-Channel: $ch" -d '{"event":"e2e-ack"}')
  local id; id=$(sed 's/^[0-9]* //' <<<"$r" | jq -r '.ackId // empty')
  check "ack on: a request with a channel gets an ackId" "~^[0-9]+$" "$id"
  check "ack on: /ack says the id is indexed" "200 {\"acks\":{\"${id:-x}\":true}}" "$(hec /ack -H "X-Splunk-Request-Channel: $ch" -d "{\"acks\":[${id:-0}]}")"
  check "ack on: no channel: indexed, no ackId" '200 {"text":"Success","code":0}' "$(hec /event -d '{"event":"e2e-ack-nochannel"}')"
  check "ack on: /ack without a channel: code 10" '400 {"text":"Data channel is missing","code":10}' "$(hec /ack -d '{"acks":[0]}')"
  check "ack on: /ack with a bad channel: code 11" '400 {"text":"Invalid data channel","code":11}' "$(hec /ack -H 'X-Splunk-Request-Channel: nope' -d '{"acks":[0]}')"
  check "ack off" "true" "$(set_setting '"splunk_hec.ack":null')"
  check "ack off: no ackId" '200 {"text":"Success","code":0}' "$(hec /event -H "X-Splunk-Request-Channel: $ch" -d '{"event":"e2e-noack"}')"
  check "ack off: /ack is code 14" '400 {"text":"ACK is disabled","code":14}' "$(hec /ack -H "X-Splunk-Request-Channel: $ch" -d '{"acks":[0]}')"

  # --- query_string_auth ---
  check "?token= refused by default" '400 {"text":"Query string authorization is not enabled","code":16}' \
    "$(HEC_AUTH= hec "/event?token=$TOKEN" -d '{"event":"e2e-qsa"}')"
  set_setting '"splunk_hec.query_string_auth":true' >/dev/null
  check "?token= with query_string_auth" '200 {"text":"Success","code":0}' \
    "$(HEC_AUTH= hec "/event?token=$TOKEN" -d '{"event":"e2e-qsa"}')"
  set_setting '"splunk_hec.query_string_auth":null' >/dev/null

  # --- metadata full ---
  set_setting '"splunk_hec.metadata":"full"' >/dev/null
  hec /event -A 'e2e-agent/1.0' -d '{"event":"e2e-full"}' >/dev/null
  d=$(doc e2e-full)
  check "metadata full: request id, node, address, user agent" "true true true e2e-agent/1.0" \
    "$(jq -r '"\(.splunk.request.id != null) \(.splunk.request.node != null) \(.network.forwarded_ip != null) \(.user_agent.original)"' <<<"$d")"
  # --- X-Forwarded-For (README "Security"), metadata still full: ignored unless the peer is a trusted proxy ---
  hec /event -H 'X-Forwarded-For: 203.0.113.77' -d '{"event":"e2e-xff-default"}' >/dev/null
  d=$(doc e2e-xff-default)
  check "X-Forwarded-For ignored by default: the sender is the peer, the header is not recorded" "true true null" \
    "$(jq -r '"\(.splunk.request.remote_address != null and .network.forwarded_ip == .splunk.request.remote_address) \(.splunk.host == .splunk.request.remote_address) \(.splunk.request.x_forwarded_for)"' <<<"$d")"
  # the peer here is Docker's side of the published port: some private address
  check "trusted_proxies: the private ranges" "true" \
    "$(set_setting '"splunk_hec.trusted_proxies":["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","::1","fc00::/7"]')"
  hec /event -H 'X-Forwarded-For: 198.51.100.7, 203.0.113.77, 10.1.2.3' -d '{"event":"e2e-xff-trusted"}' >/dev/null
  d=$(doc e2e-xff-trusted)
  check "X-Forwarded-For from a trusted proxy: the right-most entry that is not a proxy" "203.0.113.77 203.0.113.77 198.51.100.7, 203.0.113.77, 10.1.2.3" \
    "$(jq -r '"\(.network.forwarded_ip) \(.splunk.host) \(.splunk.request.x_forwarded_for)"' <<<"$d")"
  check "an invalid trusted_proxies is refused" "400" \
    "$(es PUT /_cluster/settings '{"persistent":{"splunk_hec.trusted_proxies":["10.0.0.0/8","proxy.example.com"]}}' -o /dev/null -w '%{http_code}')"
  set_setting '"splunk_hec.trusted_proxies":null' >/dev/null
  hec /event -H 'X-Forwarded-For: 203.0.113.77' -d '{"event":"e2e-xff-reset"}' >/dev/null
  check "trusted_proxies null: ignored again" "true" "$(doc e2e-xff-reset | jq -r '.network.forwarded_ip == .splunk.request.remote_address')"
  set_setting '"splunk_hec.metadata":null' >/dev/null

  # --- custom pipeline and the failure store (README "Settings") ---
  check "failure store on for logs-splunk.hec-default" "true" "$(es GET /_data_stream/logs-splunk.hec-default | jq -r '.data_streams[0].failure_store.enabled')"
  es PUT /_ingest/pipeline/logs-splunk.hec@custom '{"processors":[{"set":{"field":"e2e_custom","value":"ran"}},{"fail":{"if":"ctx.message == \"e2e-fail\"","message":"e2e forced failure"}}]}' >/dev/null
  hec /event -d '{"event":"e2e-custom"}' >/dev/null
  check "logs-splunk.hec@custom pipeline runs" "ran" "$(doc e2e-custom | jq -r .e2e_custom)"
  check "pipeline failure: answered Success" '200 {"text":"Success","code":0}' "$(hec /event -d '{"event":"e2e-fail"}')"
  check "pipeline failure: in logs-splunk.hec-default::failures" "~e2e forced failure" \
    "$(failures | jq -r '.[] | select(.document.source.message == "e2e-fail") | .error.message')"
  es PUT /_data_stream/logs-splunk.hec-default/_options '{"failure_store":{"enabled":false}}' >/dev/null
  check "failure store off: code 6 with the event's number" '400 {"text":"Invalid data format","code":6,"invalid-event-number":1}' \
    "$(hec /event -d '{"event":"e2e-before-fail"}{"event":"e2e-fail"}')"
  check "failure store off: the event before is indexed" "ran" "$(doc e2e-before-fail | jq -r .e2e_custom)"
  check "failure store off, a date Elasticsearch rejects: code 6 with the event's number" '400 {"text":"Invalid data format","code":6,"invalid-event-number":1}' \
    "$(hec /event -d '{"event":"e2e-before-baddate"}{"event":"e2e-baddate","time":1760000000123.0}')"
  es PUT /_data_stream/logs-splunk.hec-default/_options '{"failure_store":{"enabled":true}}' >/dev/null
  es DELETE /_ingest/pipeline/logs-splunk.hec@custom >/dev/null

  # --- target (README "Settings") ---
  check "target logs-myapp-default" "true" "$(set_setting '"splunk_hec.target":"logs-myapp-default"')"
  # the README's key writes to logs-splunk.hec-* only: another target needs a key that covers it
  check "the README key can't write to another target: busy" '503 {"text":"Server is busy","code":9}' "$(hec /event -d '{"event":"e2e-target-refused"}')"
  resp=$(es POST /_security/api_key '{"name":"splunk-hec-e2e-targets","role_descriptors":{"writer":{"indices":[{"names":["logs-splunk.hec-*","logs-myapp-default","logs-splunk.*-default"],"privileges":["create_doc","auto_configure"]}]}}}')
  key=$(jq -r '.encoded // empty' <<<"$resp" 2>/dev/null)
  compose exec -T es bin/elasticsearch-keystore add -x -f splunk_hec.api_key <<<"$key" >/dev/null 2>&1
  check "reload_secure_settings with a key for the other targets" "1/0" "$(es POST /_nodes/reload_secure_settings | jq -r '"\(._nodes.successful)/\(._nodes.failed)"')"
  hec /event -d '{"event":"e2e-target"}' >/dev/null
  check "event in logs-myapp-default" "e2e-target" "$(doc e2e-target logs-myapp-default | jq -r .message)"
  set_setting '"splunk_hec.target":"logs-splunk.hec-{sourcetype}"' >/dev/null
  hec '/raw?sourcetype=e2e.st' --data-binary 'e2e-target-st' >/dev/null
  check "target logs-splunk.hec-{sourcetype}: the plugin's template" "logs-splunk.hec@template" \
    "$(es GET /_data_stream/logs-splunk.hec-e2e.st | jq -r '.data_streams[0].template')"

  # --- a token limited to some destinations (README "Security"); target still logs-splunk.hec-{sourcetype}, envelope unwrap ---
  local scoped; scoped=$(uuid)
  check "token_sha256 with a scoped token" "true" \
    "$(set_setting "\"splunk_hec.token_sha256\":[\"my-app=$(sha256 "$TOKEN")\",\"e2e-scoped=$(sha256 "$scoped"):logs-splunk.hec-e2e.in*|logs-nowhere-default\"]")"
  check "scoped token, destination in its scope: accepted" '200 {"text":"Success","code":0}' \
    "$(TOKEN=$scoped hec '/raw?sourcetype=e2e.in' --data-binary 'e2e-scope-raw')"
  check "scoped token: the event is in logs-splunk.hec-e2e.in" "e2e-scoped" "$(doc e2e-scope-raw logs-splunk.hec-e2e.in | jq -r .splunk.token_name)"
  check "scoped token, destination outside its scope: code 7" '400 {"text":"Incorrect index","code":7,"invalid-event-number":0}' \
    "$(TOKEN=$scoped hec '/raw?sourcetype=e2e.out' --data-binary 'e2e-scope-refused')"
  check "scoped token, batch with an event outside its scope: code 7 with its number" '400 {"text":"Incorrect index","code":7,"invalid-event-number":1}' \
    "$(TOKEN=$scoped hec /event -d '{"event":"e2e-scope-a","sourcetype":"e2e.in"}{"event":"e2e-scope-b","sourcetype":"e2e.out"}{"event":"e2e-scope-c","sourcetype":"e2e.in"}')"
  check "scoped token: the event before the refused one is indexed, the one after is not" '["e2e-scope-raw","e2e-scope-a"]' \
    "$(docs logs-splunk.hec-e2e.in | jq -c '[.[].message]')"
  check "a token without a scope still writes there" '200 {"text":"Success","code":0}' "$(hec '/raw?sourcetype=e2e.out' --data-binary 'e2e-scope-free')"
  check "scoped token: nothing of its own outside its scope" '["e2e-scope-free"]' "$(docs logs-splunk.hec-e2e.out | jq -c '[.[].message]')"
  resp=$(es PUT /_cluster/settings "{\"persistent\":{\"splunk_hec.token_sha256\":[\"my-app=$(sha256 "$TOKEN")\",\"$(sha256 "$scoped"):E2E-Bad-Scope\"]}}" -w ' %{http_code}')
  check "a bad scope is refused, by the entry's position" "~entry 2.* 400$" "$(tr -d '\n' <<<"$resp")"
  check "a bad scope is not echoed" "0" "$(grep -c 'E2E-Bad-Scope' <<<"$resp")"
  set_setting '"splunk_hec.target":"logs-splunk.{sourcetype}-default"' >/dev/null
  hec '/raw?sourcetype=e2e.st' --data-binary 'e2e-target-st2' >/dev/null
  check "target logs-splunk.{sourcetype}-default: Elasticsearch's logs template" "logs" \
    "$(es GET /_data_stream/logs-splunk.e2e.st-default | jq -r '.data_streams[0].template')"
  check "an invalid target is refused" "400" "$(es PUT /_cluster/settings '{"persistent":{"splunk_hec.target":"Bad Target"}}' -o /dev/null -w '%{http_code}')"
  set_setting '"splunk_hec.target":null' >/dev/null
  hec /event -d '{"event":"e2e-target-back"}' >/dev/null
  check "target null: back to logs-splunk.hec-default" "e2e-target-back" "$(doc e2e-target-back | jq -r .message)"
  # all but token_sha256, which is filtered
  check "settings listed with include_defaults" "ack envelope metadata query_string_auth target templates trusted_proxies" \
    "$(es GET '/_cluster/settings?include_defaults&filter_path=*.splunk_hec*&flat_settings' | jq -r '[.[] | keys[] | sub("^splunk_hec\\."; "") | select(startswith("template.") | not)] | unique | join(" ")' | sed 's/templates\.enabled/templates/')"
}

# compat_diff_check <diff file>: hec_compat.py's diff, normalized, must be EXPECTED_DIFF exactly.
# Normalized: run markers, Splunk's host:port, the sender's address and arrival times (within a day of now)
# change from run to run. Compared block by block (a block is a case name and its indented lines); the
# failure names the cases that are new, gone or different.
compat_diff_check() {
  local norm="${1%.txt}.normalized.txt"
  python3 -I - "$1" >"$norm" <<'EOF'
import re, sys, time
now = time.time()
t = open(sys.argv[1]).read()
t = re.sub(r"hc[0-9a-f]{10}x", "hcRUNx", t)
t = re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:PORT", t)
t = re.sub(r"'(?:\d{1,3}\.){3}\d{1,3}'", "'SENDER_IP'", t)
t = re.sub(r"\b1\d{9}\.\d+\b", lambda m: "ARRIVAL" if abs(float(m.group()) - now) < 86400 else m.group(), t)
print(t, end="")
EOF
  if [ "${E2E_WRITE_EXPECTED:-}" = 1 ]; then
    cp "$norm" "$EXPECTED_DIFF"; log "  wrote $EXPECTED_DIFF"
  fi
  check "compat diff with Splunk is the expected one" "" "$(python3 -I - "$EXPECTED_DIFF" "$norm" <<'EOF'
import sys
def blocks(path):
    out, cur = {}, None
    for line in open(path):
        if line.startswith("#") or not line.strip():
            continue
        if line[0].isspace():
            out[cur].append(line.rstrip())
        else:
            cur = line.strip(); out[cur] = []
    return out
want, got = blocks(sys.argv[1]), blocks(sys.argv[2])
msg = []
new = sorted(set(got) - set(want)); gone = sorted(set(want) - set(got))
changed = sorted(k for k in set(want) & set(got) if want[k] != got[k])
if new: msg.append("new: " + " ".join(new))
if gone: msg.append("no longer differ: " + " ".join(gone))
if changed: msg.append("changed: " + " ".join(changed))
print("; ".join(msg))
EOF
)"
}

main
