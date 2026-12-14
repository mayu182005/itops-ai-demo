package dev.itops.demo.genai.summary;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Structured shift-handover summary.
 *
 * @param headline  one line
 * @param impact    who or what is affected
 * @param timeline  ordered events
 * @param severity  SEV1, SEV2 or SEV3
 * @param category  technical area
 * @param nextSteps suggested follow-up
 */
public record IncidentSummary(String headline, String impact, List<String> timeline, String severity,
                              String category, List<String> nextSteps) {

    /**
     * Checks a model answer.
     *
     * @return problems, empty when valid
     */
    List<String> problems() {
        List<String> p = new ArrayList<>();
        if (headline == null || headline.isBlank() || headline.length() > 120) {
            p.add("headline must have 1 to 120 characters");
        }
        if (impact == null || impact.isBlank()) {
            p.add("impact is missing");
        }
        if (severity == null || !Set.of("SEV1", "SEV2", "SEV3").contains(severity)) {
            p.add("severity must be SEV1, SEV2 or SEV3");
        }
        if (category == null || !Set.of("APPLICATION", "DATABASE", "NETWORK", "STORAGE", "OTHER").contains(category)) {
            p.add("category is not in the list");
        }
        if (timeline == null || timeline.isEmpty() || timeline.size() > 8) {
            p.add("timeline must have 1 to 8 entries");
        }
        if (nextSteps == null || nextSteps.isEmpty() || nextSteps.size() > 8) {
            p.add("nextSteps must have 1 to 8 entries");
        }
        return p;
    }
}
