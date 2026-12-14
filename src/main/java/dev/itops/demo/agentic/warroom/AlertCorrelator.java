package dev.itops.demo.agentic.warroom;

import dev.itops.demo.domain.Alert;
import dev.itops.demo.domain.ConfigItem;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Groups alerts that belong to one incident. Deterministic on purpose: no model is needed for graph and
 * time logic, and the grouping must be explainable.
 *
 * <p>Two alerts are joined (union-find) when they are at most {@link #WINDOW} apart and their items are
 * equal or directly dependent.
 */
@Component
public class AlertCorrelator {

    /** Maximum distance in time of two directly joined alerts. */
    static final Duration WINDOW = Duration.ofMinutes(10);

    /**
     * Correlates alerts.
     *
     * @param alerts alerts of one tenant
     * @param items  configuration items of the same tenant
     * @return groups, largest first
     */
    public List<List<Alert>> correlate(List<Alert> alerts, List<ConfigItem> items) {
        int[] parent = new int[alerts.size()];
        for (int i = 0; i < parent.length; i++) {
            parent[i] = i;
        }
        for (int i = 0; i < alerts.size(); i++) {
            for (int j = i + 1; j < alerts.size(); j++) {
                if (related(alerts.get(i), alerts.get(j), items)) {
                    parent[find(parent, i)] = find(parent, j);
                }
            }
        }
        Map<Integer, List<Alert>> groups = new HashMap<>();
        for (int i = 0; i < alerts.size(); i++) {
            groups.computeIfAbsent(find(parent, i), k -> new ArrayList<>()).add(alerts.get(i));
        }
        List<List<Alert>> result = new ArrayList<>(groups.values());
        result.forEach(g -> g.sort(Comparator.comparing(Alert::at)));
        result.sort(Comparator.<List<Alert>>comparingInt(List::size).reversed().thenComparing(g -> g.getFirst().id()));
        return result;
    }

    private static boolean related(Alert a, Alert b, List<ConfigItem> items) {
        if (Duration.between(a.at(), b.at()).abs().compareTo(WINDOW) > 0) {
            return false;
        }
        return a.ciName().equals(b.ciName()) || dependsOn(a, b, items) || dependsOn(b, a, items);
    }

    private static boolean dependsOn(Alert a, Alert b, List<ConfigItem> items) {
        return items.stream().anyMatch(i -> i.name().equals(a.ciName()) && i.dependsOn().contains(b.ciName()));
    }

    private static int find(int[] parent, int i) {
        int root = i;
        while (parent[root] != root) {
            root = parent[root];
        }
        return root;
    }
}
