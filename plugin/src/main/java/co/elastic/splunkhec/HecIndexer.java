package co.elastic.splunkhec;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.elasticsearch.action.ActionListener;
import org.elasticsearch.action.DocWriteRequest;
import org.elasticsearch.action.bulk.BulkItemResponse;
import org.elasticsearch.action.bulk.BulkRequest;
import org.elasticsearch.action.bulk.BulkResponse;
import org.elasticsearch.action.index.IndexRequest;
import org.elasticsearch.client.internal.Client;
import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.common.util.concurrent.ThreadContext;
import org.elasticsearch.ingest.IngestProcessorException;
import org.elasticsearch.rest.RestStatus;
import org.elasticsearch.xpack.core.security.action.user.AuthenticateAction;
import org.elasticsearch.xpack.core.security.action.user.AuthenticateRequest;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * Turns HEC events into documents and bulk-indexes them as the keystore API key.
 */
final class HecIndexer {

    private static final Logger logger = LogManager.getLogger(HecIndexer.class);

    /**
     * {@code retryable}: answer 503 so the sender resends (back-pressure, or the key can't write).
     * {@code firstFailed}: 0-based number of the first event that failed for good, or -1.
     */
    record Result(int indexed, int failed, boolean retryable, int firstFailed) {
        static final Result NONE = new Result(0, 0, false, -1);

        /** This result followed by the next slice's. */
        Result then(Result next) {
            return new Result(indexed + next.indexed, failed + next.failed, retryable || next.retryable,
                firstFailed >= 0 ? firstFailed : next.firstFailed);
        }
    }

    /** The request the events came in. */
    record Request(String id, long receivedMillis, String node, String client, String peer, String xForwardedFor, String endpoint, String channel, String userAgent,
                   HecService.Caller caller) {}

    private final Client client;
    private final ThreadContext threadContext;
    private final boolean security;
    private volatile String authorization;
    private volatile String target;
    private volatile boolean minimal;

    HecIndexer(Client client, ThreadContext threadContext, Settings settings) {
        this.client = client;
        this.threadContext = threadContext;
        this.security = settings.getAsBoolean("xpack.security.enabled", true);
        this.target = HecSettings.TARGET.get(settings);
        setMetadata(HecSettings.METADATA.get(settings));
        setApiKey(settings);
    }

    /**
     * Reads splunk_hec.api_key. Secure settings are only readable while the node starts and during
     * POST _nodes/reload_secure_settings, which calls this again: a new or rotated key needs no restart.
     */
    void setApiKey(Settings settings) {
        try (SecureString key = HecSettings.API_KEY.exists(settings) ? HecSettings.API_KEY.get(settings) : null) {
            this.authorization = key == null ? null : "ApiKey " + key;
        }
        if (authorization == null && security) {
            logger.warn("splunk_hec.api_key is not set in the keystore; HEC requests are answered 503 until it is");
        }
    }

    void setTarget(String target) {
        this.target = target;
    }

    void setMetadata(String metadata) {
        this.minimal = metadata.equals("minimal");
    }

    /** Without a key, with security on, nothing can be indexed: health says so. */
    boolean ready() {
        return security == false || authorization != null;
    }

    /**
     * One bulk request's worth of a batch: a large batch is indexed slice by slice, so only one slice of documents is in
     * memory. Counted in documents: a metric event is several, each with all of its dimensions.
     */
    static final int SLICE_EVENTS = 2000;
    static final long SLICE_BYTES = 8 * 1024 * 1024;

    /**
     * Most measurements in one metric event; with more, the event is refused (HecParser). Each is a document that repeats
     * the event's dimensions, so without a limit one event of 1 MB could ask for gigabytes of them. Senders put the
     * measurements of one resource at one time in an event: tens, rarely hundreds.
     */
    static final int MAX_MEASURES = 1000;

    /** How many documents a metric event with these fields becomes; see {@link #toSources}. */
    static int measures(Map<String, Object> fields) {
        int n = fields.get("metric_name") != null ? 1 : 0;
        for (String k : fields.keySet()) {
            if (k.startsWith("metric_name:")) {
                n++;
            }
        }
        return n;
    }

    void index(List<HecParser.HecEvent> events, Request req, ActionListener<Result> listener) {
        index(events, req, target, listener);
    }

    /** {@code target}: splunk_hec.target as {@link #target()} gave it, when the caller has checked the events against it. */
    void index(List<HecParser.HecEvent> events, Request req, String target, ActionListener<Result> listener) {
        String auth = authorization;
        if (security == false) {
            indexFrom(events, 0, null, req, target, null, Result.NONE, listener);
            return;
        }
        if (auth == null) {
            keyProblem("is not set in the keystore", null);
            listener.onResponse(new Result(0, events.size(), true, -1));
            return;
        }
        indexFrom(events, 0, null, req, target, auth, Result.NONE, listener);
    }

    /**
     * Indexes the batch from event {@code start} on, slice by slice. {@code rest}: the documents of that event that the
     * slice before had no room for (a metric event's documents can span slices), or null to start with the whole event.
     */
    private void indexFrom(List<HecParser.HecEvent> events, int start, Iterator<Map<String, Object>> rest, Request req, String target,
                           String auth, Result before, ActionListener<Result> listener) {
        if (auth == null) {
            bulkFrom(events, start, rest, req, target, null, before, listener);
            return;
        }
        Result notIndexed = new Result(before.indexed(), before.failed() + events.size() - start, true, before.firstFailed());
        // An action this node runs for itself, with credentials that don't authenticate (an invalidated, expired or
        // mistyped key), runs as the internal _system user instead of failing, and _system can write to any existing
        // index. So check first that the key really authenticates as an API key, and never index otherwise. Before
        // every slice, not once a request: a large batch takes a while, and the key can be invalidated meanwhile.
        try (ThreadContext.StoredContext ignore = threadContext.stashContext()) {
            threadContext.putHeader("Authorization", auth);
            client.execute(AuthenticateAction.INSTANCE, AuthenticateRequest.INSTANCE, ActionListener.wrap(r -> {
                if (r.authentication().isApiKey()) {
                    bulkFrom(events, start, rest, req, target, auth, before, listener);
                } else {
                    keyProblem("authenticates as [" + r.authentication().getEffectiveSubject().getUser().principal() + "], not as an API key",
                        null);
                    listener.onResponse(notIndexed);
                }
            }, e -> {
                keyProblem("doesn't authenticate", e);
                listener.onResponse(notIndexed);
            }));
        }
    }

    private final AtomicLong lastKeyWarning = new AtomicLong();

    /** Once a minute at most: every request fails the same way until the key is fixed. */
    private void keyProblem(String what, Exception e) {
        long now = System.nanoTime(), last = lastKeyWarning.get();
        if ((last == 0 || now - last > TimeUnit.MINUTES.toNanos(1)) && lastKeyWarning.compareAndSet(last, now)) {
            logger.warn("splunk_hec.api_key " + what + "; answering 503 and not indexing", e);
        }
    }

    /** One slice as a bulk request, then {@link #indexFrom} for what is left. */
    private void bulkFrom(List<HecParser.HecEvent> events, int start, Iterator<Map<String, Object>> rest, Request req, String target,
                          String auth, Result before, ActionListener<Result> listener) {
        BulkRequest bulk = new BulkRequest();
        boolean minimal = this.minimal;
        // event number of each bulk item: a metric event can be several documents
        List<Integer> eventOf = new ArrayList<>();
        int next = start;
        Iterator<Map<String, Object>> docs = rest;
        // the limits are checked before every document, not every event: each document is serialized as it is added
        while ((docs != null || next < events.size()) && bulk.numberOfActions() < SLICE_EVENTS && bulk.estimatedSizeInBytes() < SLICE_BYTES) {
            HecParser.HecEvent e = events.get(next);
            if (docs == null) {
                docs = toSources(e, req, minimal).iterator();
            }
            bulk.add(new IndexRequest(resolveTarget(target, e)).opType(DocWriteRequest.OpType.CREATE).source(docs.next()));
            eventOf.add(next);
            if (docs.hasNext() == false) {
                events.set(next++, null);  // the documents hold it now; let the parsed event go
                docs = null;
            }
        }
        // an event some of whose documents are still to come is not done: it is where the next slice starts
        int end = next;
        Iterator<Map<String, Object>> unsent = docs;
        try (ThreadContext.StoredContext ignore = threadContext.stashContext()) {
            if (auth != null) {
                threadContext.putHeader("Authorization", auth);
            }
            client.bulk(bulk, ActionListener.wrap(r -> {
                Result sum = before.then(summarize(r, eventOf));
                if (end < events.size() && sum.retryable() == false) {
                    indexFrom(events, end, unsent, req, target, auth, sum, listener);
                } else {
                    // a retryable failure stops the batch: the sender resends all of it
                    int skipped = events.size() - end;
                    listener.onResponse(new Result(sum.indexed(), sum.failed() + skipped, sum.retryable(), sum.firstFailed()));
                }
            }, e -> {
                logger.warn("splunk_hec bulk of {} events failed; the sender will retry", events.size() - start, e);
                listener.onResponse(new Result(before.indexed(), before.failed() + events.size() - start, true, before.firstFailed()));
            }));
        }
    }

    static Result summarize(BulkResponse resp, List<Integer> eventOf) {
        int failed = 0;
        boolean retryable = false;
        int firstFailed = -1;
        BulkItemResponse.Failure first = null;
        BulkItemResponse[] items = resp.getItems();
        for (int n = 0; n < items.length; n++) {
            BulkItemResponse item = items[n];
            if (item.isFailed()) {
                failed++;
                if (retryable(item.getFailure())) {
                    retryable = true;
                } else if (firstFailed < 0) {
                    firstFailed = eventOf.get(n);
                }
                if (first == null) {
                    first = item.getFailure();
                }
            }
        }
        if (first != null) {
            logger.warn("splunk_hec: {}/{} events failed (retry={}), first: [{}] {}", failed, resp.getItems().length, retryable,
                first.getIndex(), first.getMessage());
        }
        return new Result(items.length - failed, failed, retryable, firstFailed);
    }

    /**
     * Item failures that are about the cluster, not the event, so the sender should resend: back-pressure,
     * the API key lacking privileges, the target deleted while the bulk ran (404: the retry recreates the
     * data stream), or an internal error. Anything else is the event's own problem: the sender is told which
     * event, instead of Success.
     */
    static boolean retryable(BulkItemResponse.Failure f) {
        // an ingest pipeline that fails (a fail processor, a bad grok) answers 500, but it fails the same way on
        // every resend, and a resend would index the batch's good events again
        return retryable(f.getStatus()) && fromPipeline(f.getCause()) == false;
    }

    /** Whether an ingest processor raised it: IngestProcessorException, anywhere in the cause chain. */
    static boolean fromPipeline(Throwable t) {
        for (int depth = 0; t != null && depth < 16; t = t.getCause(), depth++) {
            if (t instanceof IngestProcessorException) {
                return true;
            }
        }
        return false;
    }

    static boolean retryable(RestStatus st) {
        return st == RestStatus.TOO_MANY_REQUESTS || st == RestStatus.SERVICE_UNAVAILABLE
            || st == RestStatus.UNAUTHORIZED || st == RestStatus.FORBIDDEN || st == RestStatus.NOT_FOUND
            || st == RestStatus.INTERNAL_SERVER_ERROR;
    }

    /** splunk_hec.target as it is now, placeholders and all. */
    String target() {
        return target;
    }

    /** Where {@code e} is written: {@code target} with its placeholders filled in from the event. */
    static String resolveTarget(String target, HecParser.HecEvent e) {
        if (target.indexOf('{') < 0) {
            return target;
        }
        return target.replace("{index}", sanitize(e.index())).replace("{sourcetype}", sanitize(sourcetype(e)));
    }

    /**
     * 0-based number of the first event whose destination the caller's token may not write to, or -1. The destination
     * is the resolved name, after {@link #sanitize}: what the token's patterns are written against.
     */
    static int firstOutOfScope(List<HecParser.HecEvent> events, HecService.Caller caller, String target) {
        if (caller.scope().isEmpty() || events.isEmpty()) {
            return -1;
        }
        if (target.indexOf('{') < 0) {
            return caller.allows(target) ? -1 : 0;  // one destination for every event
        }
        for (int i = 0; i < events.size(); i++) {
            if (caller.allows(resolveTarget(target, events.get(i))) == false) {
                return i;
            }
        }
        return -1;
    }

    /** Longest name part: two of them still fit Elasticsearch's 255-byte limit on backing index names. */
    static final int MAX_NAME_PART = 100;

    private static final Pattern NOT_NAME_CHAR = Pattern.compile("[^a-z0-9_.]");
    private static final Pattern WINDOWS_PATH = Pattern.compile("^[A-Za-z]:\\\\.*");

    /** Data stream name parts: lowercase, no '-', no characters ES rejects, not too long. */
    static String sanitize(String v) {
        if (v == null || v.isEmpty()) {
            return "unknown";
        }
        String s = NOT_NAME_CHAR.matcher(v.toLowerCase(Locale.ROOT)).replaceAll("_");
        s = s.startsWith("_") || s.startsWith(".") ? "x" + s : s;
        return s.length() > MAX_NAME_PART ? s.substring(0, MAX_NAME_PART) : s;
    }

    /** Splunk's defaults when the sender gives none: sourcetype httpevent, source http:<token name>, host = the sender. */
    static String sourcetype(HecParser.HecEvent e) {
        return e.sourcetype() != null ? e.sourcetype() : "httpevent";
    }

    /**
     * One document per event; a Splunk metric event ({@code "event":"metric"}) becomes one document per
     * measurement instead, with {@code metric.name}/{@code metric.value} and the other fields as dimensions.
     * Splunk's formats: single ({@code metric_name} + {@code _value}) and multi ({@code "metric_name:<name>": value},
     * what the OpenTelemetry Collector sends). Left as fields, the dotted names would nest into objects.
     */
    static List<Map<String, Object>> toSources(HecParser.HecEvent e, Request req, boolean minimal) {
        if ("metric".equals(e.event()) == false) {
            return List.of(toSource(e, req, minimal));
        }
        Map<String, Object> dims = new java.util.LinkedHashMap<>();
        Map<String, Object> measures = new java.util.LinkedHashMap<>();
        for (Map.Entry<String, Object> f : e.fields().entrySet()) {
            String k = f.getKey();
            if (k.startsWith("metric_name:")) {
                measures.put(k.substring("metric_name:".length()), f.getValue());
            } else if (k.equals("metric_name") || k.equals("_value")) {
                continue;
            } else {
                dims.put(k, f.getValue());
            }
        }
        if (e.fields().get("metric_name") != null) {
            measures.put(String.valueOf(e.fields().get("metric_name")), e.fields().get("_value"));
        }
        if (measures.isEmpty()) {
            return List.of(toSource(e, req, minimal));
        }
        Object type = dims.remove("metric_type");
        List<Map<String, Object>> out = new java.util.ArrayList<>(measures.size());
        for (Map.Entry<String, Object> m : measures.entrySet()) {
            HecParser.HecEvent one = new HecParser.HecEvent(e.event(), e.time(), e.host(), e.source(), e.sourcetype(), e.index(), dims);
            Map<String, Object> src = toSource(one, req, minimal);
            Map<String, Object> metric = new HashMap<>();
            metric.put("name", m.getKey());
            Double v = number(m.getValue());
            if (v != null) {
                metric.put("value", v);
            }
            if (type != null) {
                metric.put("type", String.valueOf(type));
            }
            src.put("metric", metric);
            src.put("message", m.getKey() + "=" + m.getValue());
            out.add(src);
        }
        return out;
    }

    private static Double number(Object v) {
        if (v instanceof Number n) {
            return n.doubleValue();
        }
        try {
            return v == null ? null : Double.parseDouble(v.toString().trim());
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    /** {@code minimal}: without the request's details (splunk_hec.metadata). */
    static Map<String, Object> toSource(HecParser.HecEvent e, Request req, boolean minimal) {
        Map<String, Object> src = new HashMap<>();
        String received = Instant.ofEpochMilli(req.receivedMillis()).toString();
        Instant time = e.time() == null ? null : Instant.ofEpochSecond((long) Math.floor(e.time()),
            Math.round((e.time() - Math.floor(e.time())) * 1_000_000d) * 1000);
        src.put("@timestamp", (time != null ? time : Instant.ofEpochMilli(req.receivedMillis())).toString());

        Map<String, Object> splunk = new HashMap<>();
        if (time != null) {
            splunk.put("time", time.toString());
        }
        // the event as sent; an object event is its JSON text. Nothing is parsed out of it.
        src.put("message", e.event() instanceof String s ? s : Json.write(e.event()));
        String host = e.host() != null ? e.host() : req.client();
        String source = e.source() != null ? e.source() : "http:" + (req.caller().name().isEmpty() ? "hec" : req.caller().name());
        if (host != null) {
            src.put("host", Map.of("name", host));
            splunk.put("host", host);
        }
        if (source.startsWith("/") || WINDOWS_PATH.matcher(source).matches()) {
            src.put("log", Map.of("file", Map.of("path", source)));
        }
        splunk.put("source", source);
        splunk.put("sourcetype", sourcetype(e));
        if (e.index() != null) {
            splunk.put("index", e.index());
        }
        if (e.fields().isEmpty() == false) {
            splunk.put("fields", e.fields());
        }
        if (req.caller().name().isEmpty() == false) {
            splunk.put("token_name", req.caller().name());
        }
        putIfNotNull(splunk, "channel", req.channel());
        splunk.put("hec", Map.of("endpoint", req.endpoint()));
        src.put("splunk", splunk);
        Map<String, Object> agent = agent(req.userAgent());
        if (agent != null) {
            src.put("agent", agent);
        }
        Map<String, Object> event = new HashMap<>();
        event.put("module", "splunk_hec");
        src.put("event", event);
        if (minimal) {
            return src;
        }
        splunk.put("token_sha256", req.caller().sha256());
        Map<String, Object> r = new HashMap<>();
        r.put("id", req.id());
        r.put("received", received);
        putIfNotNull(r, "node", req.node());
        putIfNotNull(r, "remote_address", req.peer());
        putIfNotNull(r, "x_forwarded_for", req.xForwardedFor());
        splunk.put("request", r);
        if (req.client() != null) {
            src.put("network", Map.of("forwarded_ip", req.client()));
        }
        if (req.userAgent() != null) {
            src.put("user_agent", Map.of("original", req.userAgent()));
        }
        event.put("ingested", received);
        return src;
    }

    /**
     * What sent the event, from the User-Agent's first product token: "OpenTelemetry Collector Contrib/0.120.0
     * (linux/amd64)" is type "OpenTelemetry Collector Contrib", version "0.120.0". Null without a User-Agent.
     */
    static Map<String, Object> agent(String userAgent) {
        String ua = userAgent == null ? "" : userAgent.trim();
        if (ua.isEmpty()) {
            return null;
        }
        int slash = ua.indexOf('/');
        if (slash < 0) {
            return Map.of("type", ua.split("\\s", 2)[0]);
        }
        String type = ua.substring(0, slash).trim();
        if (type.isEmpty()) {
            return null;   // a version of nothing names no sender
        }
        int end = slash + 1;
        while (end < ua.length() && Character.isWhitespace(ua.charAt(end)) == false && ua.charAt(end) != ';' && ua.charAt(end) != ')') {
            end++;
        }
        String version = ua.substring(slash + 1, end);
        return version.isEmpty() ? Map.of("type", type) : Map.of("type", type, "version", version);
    }

    private static void putIfNotNull(Map<String, Object> m, String k, Object v) {
        if (v != null) {
            m.put(k, v);
        }
    }
}
