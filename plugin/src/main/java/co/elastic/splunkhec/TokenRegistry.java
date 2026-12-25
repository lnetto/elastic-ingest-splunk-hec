package co.elastic.splunkhec;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Allowed HEC tokens, from {@code splunk_hec.token_sha256}: SHA-256 fingerprints, optionally named
 * ({@code name=<sha256>}) and optionally limited to some destinations ({@code <sha256>:<pattern>|<pattern>}). The
 * name becomes {@code splunk.token_name} on every event that token sends; the patterns ('*' wildcards) are matched
 * against the index or data stream an event would be written to. The separator is '|', not ',': a list setting
 * given as one string (an environment variable, {@code a,b} in elasticsearch.yml) is split at commas.
 */
final class TokenRegistry {

    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_.:@-]{1,128}");
    /** What an index or data stream name can hold (HecSettings.INDEX_NAME), and '*'. */
    private static final Pattern SCOPE = Pattern.compile("[a-z0-9_.+*-]{1,255}");

    /** {@code sha256}: the fingerprint's hex digits; {@code name}: "" when unnamed; {@code scope}: empty when unlimited. */
    record Token(byte[] sha256, String name, List<String> scope) {}

    private volatile List<Token> allowed = List.of();

    void set(List<String> entries) {
        allowed = parse(entries);
    }

    /**
     * Rejects a bad PUT _cluster/settings up front. The message says which entry, never what it holds: a token pasted
     * where its SHA-256 belongs must not come back in the error or reach the log (a base64 token ends in '=', so even
     * what reads as the name can be the token, and one with a ':' reads as a scope).
     */
    static void validate(List<String> entries) {
        parse(entries);
    }

    private static List<Token> parse(List<String> entries) {
        List<Token> tokens = new ArrayList<>();
        List<String> hashes = new ArrayList<>();
        for (int i = 0; i < entries.size(); i++) {
            String e = entries.get(i).trim();
            String name = "";
            int eq = e.indexOf('=');
            if (eq > 0) {
                name = e.substring(0, eq).trim();
                if (NAME.matcher(name).matches() == false) {
                    throw new IllegalArgumentException("splunk_hec.token_sha256: the name of entry " + (i + 1) + " must match " + NAME.pattern());
                }
                e = e.substring(eq + 1).trim();
            }
            int colon = e.indexOf(':');
            String hash = (colon < 0 ? e : e.substring(0, colon)).trim().toLowerCase(Locale.ROOT);
            if (SHA256.matcher(hash).matches() == false) {
                throw new IllegalArgumentException("splunk_hec.token_sha256: entry " + (i + 1) + " is not a SHA-256 hex digest "
                    + "(64 hex characters, or name=<64 hex characters>, either followed by :<pattern>|<pattern> to limit where it writes)");
            }
            List<String> scope = new ArrayList<>();
            if (colon >= 0) {
                // an empty scope is a mistake, not "everything": refused rather than read as no limit
                for (String p : e.substring(colon + 1).split("\\|", -1)) {
                    if (SCOPE.matcher(p.trim()).matches() == false) {
                        throw new IllegalArgumentException("splunk_hec.token_sha256: the scope of entry " + (i + 1) + " must be one or more "
                            + "index patterns separated by '|', each matching " + SCOPE.pattern());
                    }
                    scope.add(p.trim());
                }
            }
            // the same token twice is harmless (the last name counts) until one of the two limits it: which would win?
            int same = hashes.indexOf(hash);
            if (same >= 0 && (scope.isEmpty() == false || tokens.get(same).scope().isEmpty() == false)) {
                throw new IllegalArgumentException("splunk_hec.token_sha256: entries " + (same + 1) + " and " + (i + 1) + " are the same "
                    + "token; a token with a scope must be listed once");
            }
            hashes.add(hash);
            tokens.add(new Token(hash.getBytes(StandardCharsets.US_ASCII), name, List.copyOf(scope)));
        }
        return List.copyOf(tokens);
    }

    /**
     * The entry for the token with this fingerprint (hex, as {@link HecService#sha256} gives it), or null if the token
     * is not allowed. Every entry is compared, each in constant time: how long the answer takes says nothing about
     * how much of a fingerprint matched, nor which entry did.
     */
    Token match(String sha256) {
        byte[] hash = sha256.getBytes(StandardCharsets.US_ASCII);
        Token found = null;
        for (Token t : allowed) {
            if (MessageDigest.isEqual(t.sha256(), hash)) {
                found = t;
            }
        }
        return found;
    }
}
