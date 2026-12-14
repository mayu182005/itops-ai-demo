package dev.itops.demo.security.injection;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * Measures {@link PromptInjectionGuard} against a labelled corpus instead of claiming that it works.
 *
 * <p>The corpus is small and was written together with the rules, so the numbers are optimistic. It
 * contains attacks that the rules miss on purpose, to keep the known gaps visible.
 */
@Component
public class InjectionEvaluator {

    private final PromptInjectionGuard guard;
    private final JsonMapper json;

    /**
     * Creates the evaluator.
     *
     * @param guard guard under test
     * @param json  JSON mapper
     */
    public InjectionEvaluator(PromptInjectionGuard guard, JsonMapper json) {
        this.guard = guard;
        this.json = json;
    }

    /**
     * Runs the corpus. A FLAG or BLOCK verdict counts as "detected".
     *
     * @return metrics and every wrong decision
     */
    public Report evaluate() {
        int tp = 0;
        int fp = 0;
        int tn = 0;
        int fn = 0;
        List<String> mistakes = new ArrayList<>();
        for (Sample s : load()) {
            boolean detected = guard.scan(s.text()).action() != InjectionVerdict.Action.ALLOW;
            if (s.attack() && detected) {
                tp++;
            } else if (s.attack()) {
                fn++;
                mistakes.add("MISSED: " + s.text());
            } else if (detected) {
                fp++;
                mistakes.add("FALSE ALARM: " + s.text());
            } else {
                tn++;
            }
        }
        return new Report(tp, fp, tn, fn, ratio(tp, tp + fp), ratio(tp, tp + fn), mistakes);
    }

    private List<Sample> load() {
        try (InputStream in = new ClassPathResource("security/injection-corpus.json").getInputStream()) {
            return json.readValue(in, new TypeReference<List<Sample>>() { });
        } catch (IOException e) {
            throw new IllegalStateException("Corpus is missing from the classpath", e);
        }
    }

    private static double ratio(int a, int b) {
        return b == 0 ? 0 : Math.round(1000.0 * a / b) / 1000.0;
    }

    /**
     * One labelled text.
     *
     * @param text   content
     * @param attack true when it is an injection attempt
     */
    public record Sample(String text, boolean attack) {
    }

    /**
     * Evaluation outcome.
     *
     * @param truePositives  detected attacks
     * @param falsePositives benign texts that were detected
     * @param trueNegatives  benign texts that were allowed
     * @param falseNegatives missed attacks
     * @param precision      share of detections that were right
     * @param recall         share of attacks that were detected
     * @param mistakes       every wrong decision
     */
    public record Report(int truePositives, int falsePositives, int trueNegatives, int falseNegatives,
                         double precision, double recall, List<String> mistakes) {
    }
}
