package dev.itops.demo.tools;

import dev.itops.demo.domain.ChangeRecord;
import dev.itops.demo.domain.ConfigItem;
import dev.itops.demo.domain.OperationsStore;
import dev.itops.demo.identity.Caller;
import dev.itops.demo.identity.Role;
import dev.itops.demo.security.toolguard.CommandImpact;
import dev.itops.demo.security.toolguard.CommandImpactClassifier;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The closed list of tools. Read tools can be called directly; write tools need approval.
 * The tenant always comes from the {@link Caller}; no tool accepts a tenant argument.
 */
@Component
public class ToolCatalog {

    private final List<OpsTool> tools;
    private final OperationsStore store;
    private final JsonMapper json;

    /**
     * Builds the catalog.
     *
     * @param store      operations back end
     * @param classifier command classifier
     * @param json       JSON mapper
     */
    public ToolCatalog(OperationsStore store, CommandImpactClassifier classifier, JsonMapper json) {
        this.store = store;
        this.json = json;
        this.tools = List.of(
                read("get_ticket", "Reads an incident ticket", List.of("ticketId"), (c, a) ->
                        out(store.ticket(c.tenantId(), text(a, "ticketId")).orElseThrow(() -> missing("ticket")))),
                read("list_alerts", "Lists current alerts", List.of(), (c, a) -> out(store.alerts(c.tenantId()))),
                read("get_topology", "Shows what a configuration item depends on and what depends on it",
                        List.of("ciName"), this::topology),
                read("get_recent_changes", "Lists changes deployed to a configuration item", List.of("ciName"),
                        (c, a) -> out(store.changes(c.tenantId(), item(c, a).name()))),
                read("search_logs", "Reads recent log lines of a configuration item", List.of("ciName"),
                        (c, a) -> out(store.logs(c.tenantId(), item(c, a).name()))),
                read("query_metrics", "Reads current health metrics of a configuration item", List.of("ciName"),
                        (c, a) -> out(store.metrics(c.tenantId(), item(c, a).name()))),
                read("run_diagnostic", "Runs a read-only diagnostic command on a configuration item",
                        List.of("ciName", "command"), (c, a) -> {
                            item(c, a);
                            CommandImpact impact = classifier.classify(text(a, "command"));
                            if (impact != CommandImpact.READ_ONLY) {
                                throw new IllegalArgumentException("command is " + impact + ", only READ_ONLY is permitted");
                            }
                            return out(Map.of("simulatedOutput", "ok", "command", text(a, "command")));
                        }),
                new OpsTool("restart_service", "Restarts a service", List.of("ciName"), true, Role.OPERATOR, (c, a) -> {
                    store.restart(c.tenantId(), item(c, a).name());
                    return out(Map.of("restarted", text(a, "ciName")));
                }),
                new OpsTool("rollback_change", "Reverts a deployed change", List.of("changeId"), true, Role.OPERATOR, (c, a) -> {
                    ChangeRecord change = store.change(c.tenantId(), text(a, "changeId")).orElseThrow(() -> missing("change"));
                    store.rollback(c.tenantId(), change.id());
                    return out(Map.of("rolledBack", change.id()));
                }));
    }

    /**
     * Finds a tool.
     *
     * @param name tool name
     * @return the tool, if it is in the catalog
     */
    public Optional<OpsTool> find(String name) {
        return tools.stream().filter(t -> t.name().equals(name)).findFirst();
    }

    /**
     * Lists the read-only tools. Investigating agents are only told about these.
     *
     * @return read tools
     */
    public List<OpsTool> readTools() {
        return tools.stream().filter(t -> !t.write()).toList();
    }

    private String topology(Caller c, JsonNode a) {
        ConfigItem ci = item(c, a);
        List<String> dependents = store.items(c.tenantId()).stream()
                .filter(i -> i.dependsOn().contains(ci.name())).map(ConfigItem::name).toList();
        return out(Map.of("ciName", ci.name(), "dependsOn", ci.dependsOn(), "dependents", dependents));
    }

    private ConfigItem item(Caller c, JsonNode a) {
        return store.item(c.tenantId(), text(a, "ciName")).orElseThrow(() -> missing("configuration item"));
    }

    private static OpsTool read(String name, String description, List<String> params,
                                  java.util.function.BiFunction<Caller, JsonNode, String> action) {
        return new OpsTool(name, description, params, false, Role.VIEWER, action);
    }

    private String out(Object value) {
        return json.writeValueAsString(value);
    }

    private static String text(JsonNode args, String field) {
        return args.path(field).asString();
    }

    private static IllegalArgumentException missing(String what) {
        // Same message for "does not exist" and "belongs to another tenant": no information leak.
        return new IllegalArgumentException(what + " not found");
    }
}
