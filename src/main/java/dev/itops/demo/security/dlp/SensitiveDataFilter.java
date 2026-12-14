package dev.itops.demo.security.dlp;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/**
 * <b>AI Security use case 2: sensitive-data protection</b> (OWASP LLM02).
 *
 * <p>Runs before any text leaves for a model provider and again on the answer. There are two classes:
 * <ul>
 *   <li><b>secrets</b> (keys, passwords, tokens, card numbers) are destroyed: {@code [SECRET_REDACTED]};</li>
 *   <li><b>personal data</b> (e-mail, IP, phone) is replaced by a stable placeholder that
 *       {@link RedactionVault} can restore for the same caller.</li>
 * </ul>
 * Card numbers must pass the Luhn check, which keeps long numeric ids from being redacted.
 */
@Component
public class SensitiveDataFilter {

    private static final String SECRET = "[SECRET_REDACTED]";

    private static final List<Detector> SECRETS = List.of(
            new Detector("PRIVATE_KEY", Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\\z)", Pattern.DOTALL)),
            new Detector("JWT", Pattern.compile("\\beyJ[\\w-]+\\.[\\w-]+\\.[\\w-]+")),
            new Detector("AWS_KEY", Pattern.compile("\\b(AKIA|ASIA)[A-Z0-9]{16}\\b")),
            new Detector("URL_CREDENTIALS", Pattern.compile("(?<=://)[^\\s:/@]+:[^\\s/@]+(?=@)")),
            new Detector("AUTH_HEADER", Pattern.compile("(?i)(?<=\\b(bearer|basic)\\s)[A-Za-z0-9._~+/=-]{8,}")),
            // The value class also stops at quotes and at a backslash, so JSON text stays valid JSON.
            new Detector("ASSIGNMENT", Pattern.compile("(?i)(?<=\\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token)\\\\?[\"']?\\s{0,3}[=:]\\s{0,3}\\\\?[\"']?)(?!\\[SECRET)[^\\s\"'\\\\,;}]+")));

    private static final Pattern CARD = Pattern.compile("\\b\\d(?:[ -]?\\d){12,18}\\b");

    private static final List<Detector> PERSONAL = List.of(
            new Detector("EMAIL", Pattern.compile("\\b[\\w.+-]+@[\\w-]+(?:\\.[\\w-]+)+\\b")),
            new Detector("IP", Pattern.compile("\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b")),
            new Detector("PHONE", Pattern.compile("(?<!\\w)\\+\\d{1,3}[ -]?\\d{3,5}[ -]?\\d{3,5}(?:[ -]?\\d{2,4})?\\b")));

    /**
     * Redacts secrets and personal data.
     *
     * @param text  text that is about to leave the trust boundary
     * @param vault session vault that remembers the personal data
     * @return redacted text and the number of findings per type
     */
    public Result redact(String text, RedactionVault vault) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        String out = secrets(text, counts);
        for (Detector d : PERSONAL) {
            out = replace(out, d, counts, v -> vault.tokenFor(d.type(), v));
        }
        return new Result(out, counts);
    }

    /**
     * Destroys secrets only. Applied to answers, where the caller may see personal data of the own tenant.
     *
     * @param text model answer
     * @return cleaned text and the number of findings per type
     */
    public Result scrubSecrets(String text) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        return new Result(secrets(text, counts), counts);
    }

    private static String secrets(String text, Map<String, Integer> counts) {
        String out = text;
        for (Detector d : SECRETS) {
            out = replace(out, d, counts, v -> SECRET);
        }
        return replace(out, new Detector("CARD", CARD), counts, v -> luhn(v) ? SECRET : v);
    }

    private static String replace(String text, Detector d, Map<String, Integer> counts,
                                  java.util.function.UnaryOperator<String> replacement) {
        Matcher m = d.pattern().matcher(text);
        return m.replaceAll(r -> {
            String with = replacement.apply(r.group());
            if (!with.equals(r.group())) {
                counts.merge(d.type(), 1, Integer::sum);
            }
            return Matcher.quoteReplacement(with);
        });
    }

    private static boolean luhn(String value) {
        String digits = value.replaceAll("\\D", "");
        int sum = 0;
        boolean twice = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int n = digits.charAt(i) - '0';
            if (twice) {
                n = n * 2 > 9 ? n * 2 - 9 : n * 2;
            }
            sum += n;
            twice = !twice;
        }
        return sum % 10 == 0;
    }

    /**
     * Redaction outcome.
     *
     * @param text   redacted text
     * @param counts findings per type; never contains the values
     */
    public record Result(String text, Map<String, Integer> counts) {
    }

    private record Detector(String type, Pattern pattern) {
    }
}
