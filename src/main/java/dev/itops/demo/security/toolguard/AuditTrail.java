package dev.itops.demo.security.toolguard;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * Tamper-evident audit log of every AI decision.
 *
 * <p>Each entry contains an HMAC-SHA-256 over its own fields and the HMAC of the entry before it.
 * Editing or removing an entry in the middle breaks the chain. Removing the newest entries cannot be
 * detected without an external checkpoint. The key lives in this process only; production would keep it
 * in a KMS and ship entries to write-once storage.
 */
@Component
public class AuditTrail {

    private final List<Entry> entries = new ArrayList<>();
    private final byte[] key = new byte[32];

    /** Creates an empty trail with a random key. */
    public AuditTrail() {
        new SecureRandom().nextBytes(key);
    }

    /**
     * Appends an entry.
     *
     * @param tenant tenant id
     * @param user   human on whose behalf the AI acts
     * @param action for example {@code TOOL:restart_service}
     * @param result for example {@code ALLOWED}
     * @param detail reason; must not contain sensitive values
     */
    public synchronized void record(String tenant, String user, String action, String result, String detail) {
        String previous = entries.isEmpty() ? "" : entries.getLast().mac();
        Instant now = Instant.now();
        long seq = entries.size() + 1L;
        entries.add(new Entry(seq, now, tenant, user, action, result, detail,
                mac(seq, now, tenant, user, action, result, detail, previous)));
    }

    /**
     * Lists the entries of one tenant.
     *
     * @param tenant tenant id
     * @return entries, oldest first
     */
    public synchronized List<Entry> entries(String tenant) {
        return entries.stream().filter(e -> e.tenant().equals(tenant)).toList();
    }

    /**
     * Recomputes the chain.
     *
     * @return true when no entry was altered
     */
    public synchronized boolean verify() {
        String previous = "";
        for (Entry e : entries) {
            String expected = mac(e.seq(), e.at(), e.tenant(), e.user(), e.action(), e.result(), e.detail(), previous);
            if (!MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), e.mac().getBytes(StandardCharsets.UTF_8))) {
                return false;
            }
            previous = e.mac();
        }
        return true;
    }

    /**
     * Test hook that simulates an attacker editing the stored log.
     *
     * @param index position to overwrite
     * @param entry forged entry
     */
    synchronized void tamper(int index, Entry entry) {
        entries.set(index, entry);
    }

    private String mac(Object... fields) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            for (Object field : fields) {
                byte[] bytes = String.valueOf(field).getBytes(StandardCharsets.UTF_8);
                // Length prefix: ("ab","c") and ("a","bc") must not collide.
                mac.update(java.nio.ByteBuffer.allocate(4).putInt(bytes.length).array());
                mac.update(bytes);
            }
            return HexFormat.of().formatHex(mac.doFinal());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * One audit entry.
     *
     * @param seq    sequence number
     * @param at     time
     * @param tenant tenant id
     * @param user   human on whose behalf the AI acted
     * @param action what was attempted
     * @param result decision
     * @param detail reason
     * @param mac    chained HMAC
     */
    public record Entry(long seq, Instant at, String tenant, String user, String action, String result,
                        String detail, String mac) {
    }
}
