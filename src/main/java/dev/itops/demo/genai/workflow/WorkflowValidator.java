package dev.itops.demo.genai.workflow;

import dev.itops.demo.security.toolguard.CommandImpact;
import dev.itops.demo.security.toolguard.CommandImpactClassifier;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Checks a generated workflow before a human ever sees it: structure (ids, targets, cycles,
 * reachability) and safety (no destructive command, approval before each change on <em>every</em> path).
 */
@Component
public class WorkflowValidator {

    private static final int MAX_STEPS = 30;
    private static final Set<String> TYPES = Set.of("SCRIPT", "APPROVAL", "NOTIFY");

    private final CommandImpactClassifier classifier;

    /**
     * Creates the validator.
     *
     * @param classifier command classifier
     */
    public WorkflowValidator(CommandImpactClassifier classifier) {
        this.classifier = classifier;
    }

    /**
     * Validates a workflow.
     *
     * @param w generated workflow
     * @return problems, empty when valid
     */
    public List<String> validate(Workflow w) {
        if (w.name() == null || w.name().isBlank() || w.steps() == null || w.steps().isEmpty() || w.steps().size() > MAX_STEPS) {
            return List.of("name and 1 to " + MAX_STEPS + " steps are required");
        }
        Set<String> errors = new LinkedHashSet<>();
        Map<String, Workflow.Step> byId = new LinkedHashMap<>();
        for (Workflow.Step s : w.steps()) {
            if (s == null || blank(s.id()) || blank(s.command()) || s.type() == null || !TYPES.contains(s.type())) {
                return List.of("every step needs id, command and a type out of SCRIPT, APPROVAL, NOTIFY");
            }
            if (Workflow.END.equals(s.id()) || byId.put(s.id(), s) != null) {
                errors.add("duplicate or reserved step id " + s.id());
            }
            if (s.type().equals("SCRIPT") && classifier.classify(s.command()) == CommandImpact.DESTRUCTIVE) {
                errors.add("step " + s.id() + " uses a destructive command, which is not permitted");
            }
        }
        for (Workflow.Step s : w.steps()) {
            for (String target : targets(s)) {
                if (target == null || !target.equals(Workflow.END) && !byId.containsKey(target)) {
                    errors.add("step " + s.id() + " points to unknown step " + target);
                }
            }
        }
        if (!errors.isEmpty()) {
            return List.copyOf(errors);
        }
        Set<String> reached = new HashSet<>();
        walk(w.steps().getFirst(), false, byId, new HashSet<>(), reached, new HashSet<>(), errors);
        byId.keySet().stream().filter(id -> !reached.contains(id)).forEach(id -> errors.add("step " + id + " is unreachable"));
        return List.copyOf(errors);
    }

    /** Depth-first walk. A step is expanded at most twice: once approved and once not approved. */
    private void walk(Workflow.Step s, boolean approved, Map<String, Workflow.Step> byId, Set<String> path,
                      Set<String> reached, Set<String> done, Set<String> errors) {
        if (!path.add(s.id())) {
            errors.add("cycle at step " + s.id());
            return;
        }
        reached.add(s.id());
        if (done.add(s.id() + "|" + approved)) {
            if (s.type().equals("SCRIPT") && !approved && classifier.classify(s.command()) != CommandImpact.READ_ONLY) {
                errors.add("step " + s.id() + " changes something without a preceding APPROVAL step");
            }
            List<String> targets = targets(s);
            for (int i = 0; i < targets.size(); i++) {
                Workflow.Step next = byId.get(targets.get(i));
                if (next != null) {
                    // Only the success branch of an APPROVAL step counts as approved.
                    boolean nowApproved = s.type().equals("APPROVAL") ? i == 0 : approved;
                    walk(next, nowApproved, byId, path, reached, done, errors);
                }
            }
        }
        path.remove(s.id());
    }

    private static List<String> targets(Workflow.Step s) {
        List<String> t = new ArrayList<>();
        t.add(s.next());
        t.add(s.onFailure());
        return t;
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}
