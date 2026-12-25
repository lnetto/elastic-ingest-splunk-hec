package co.elastic.splunkhec;

import org.elasticsearch.common.network.InetAddresses;

import java.util.ArrayList;
import java.util.List;

/**
 * The proxies whose X-Forwarded-For is believed, from {@code splunk_hec.trusted_proxies}: IP addresses and CIDR
 * ranges. Anyone can send the header, so it only counts when the request's direct peer is one of them.
 */
final class TrustedProxies {

    static final TrustedProxies NONE = new TrustedProxies(List.of());

    /** An address and how many of its leading bits a member shares; a single address is all of them. */
    private record Net(byte[] address, int prefix) {}

    private final List<Net> nets;

    private TrustedProxies(List<Net> nets) {
        this.nets = nets;
    }

    /** Rejects a bad PUT _cluster/settings (or elasticsearch.yml) up front. */
    static void validate(List<String> entries) {
        parse(entries);
    }

    static TrustedProxies parse(List<String> entries) {
        List<Net> nets = new ArrayList<>();
        for (int i = 0; i < entries.size(); i++) {
            String e = entries.get(i).trim();
            int slash = e.indexOf('/');
            byte[] address = bytes(slash < 0 ? e : e.substring(0, slash));
            int prefix = address == null ? -1 : slash < 0 ? address.length * 8 : prefix(e.substring(slash + 1), address.length * 8);
            if (prefix < 0) {
                throw new IllegalArgumentException("splunk_hec.trusted_proxies: entry " + (i + 1) + " is not an IP address or a CIDR "
                    + "range (10.0.0.5, 10.0.0.0/8, 2001:db8::/32)");
            }
            nets.add(new Net(address, prefix));
        }
        return nets.isEmpty() ? NONE : new TrustedProxies(List.copyOf(nets));
    }

    /** A prefix length of 0 to {@code bits}, or -1. */
    private static int prefix(String s, int bits) {
        if (s.isEmpty() || s.length() > 3 || s.chars().allMatch(c -> c >= '0' && c <= '9') == false) {
            return -1;
        }
        int n = Integer.parseInt(s);
        return n <= bits ? n : -1;
    }

    /** The address as 4 or 16 bytes (an IPv4-mapped IPv6 address as its 4), or null when it isn't one. Never a DNS lookup. */
    private static byte[] bytes(String ip) {
        if (ip == null || ip.isEmpty() || ip.length() > 64) {
            return null;
        }
        int zone = ip.indexOf('%');  // fe80::1%eth0, as a socket can report a link-local peer
        String s = zone > 0 ? ip.substring(0, zone) : ip;
        try {
            return InetAddresses.isInetAddress(s) ? InetAddresses.forString(s).getAddress() : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Whether {@code ip} is one of the proxies; false for anything that isn't an IP address. */
    boolean contains(String ip) {
        if (nets.isEmpty()) {
            return false;
        }
        byte[] a = bytes(ip);
        if (a == null) {
            return false;
        }
        for (Net n : nets) {
            if (n.address().length == a.length && samePrefix(n.address(), a, n.prefix())) {
                return true;
            }
        }
        return false;
    }

    private static boolean samePrefix(byte[] a, byte[] b, int bits) {
        int whole = bits / 8, rest = bits % 8;
        for (int i = 0; i < whole; i++) {
            if (a[i] != b[i]) {
                return false;
            }
        }
        return rest == 0 || ((a[whole] ^ b[whole]) & (0xff << (8 - rest))) == 0;
    }

    /**
     * The sender's address. Without trusted proxies, or when the direct peer isn't one, that is the peer: the header
     * is whatever the sender wrote. From a trusted proxy it is the right-most X-Forwarded-For entry that is not a
     * trusted proxy itself: each proxy appends the address it saw, so entries are believable from the right, up to
     * and including the first one no trusted proxy vouches for; what is left of it comes from the sender. An entry
     * that isn't an address ("unknown") ends the walk the same way, with the peer. Proxies may add a port.
     */
    String client(String xff, String peer) {
        if (xff == null || contains(peer) == false) {
            return peer;
        }
        for (int end = xff.length(); end > 0; ) {
            int comma = xff.lastIndexOf(',', end - 1);
            String entry = xff.substring(comma + 1, end).trim();
            if (entry.startsWith("[") && entry.indexOf(']') > 0) {
                entry = entry.substring(1, entry.indexOf(']')); // [v6]:port
            } else if (entry.indexOf(':') > 0 && entry.indexOf(':') == entry.lastIndexOf(':')) {
                entry = entry.substring(0, entry.indexOf(':')); // v4:port
            }
            if (entry.indexOf('%') >= 0 || bytes(entry) == null) {
                return peer;
            }
            if (contains(entry) == false) {
                return entry;
            }
            end = comma;
        }
        return peer;
    }
}
