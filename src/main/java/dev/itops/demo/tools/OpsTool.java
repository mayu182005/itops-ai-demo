package dev.itops.demo.tools;

import dev.itops.demo.identity.Caller;
import dev.itops.demo.identity.Role;
import dev.langchain4j.agent.tool.ToolSpecification;
import dev.langchain4j.model.chat.request.json.JsonObjectSchema;
import java.util.List;
import java.util.function.BiFunction;
import tools.jackson.databind.JsonNode;

/**
 * A capability that an agent may request. Describes itself to the model and carries its own policy.
 *
 * @param name         tool name
 * @param description  explanation for the model
 * @param parameters   names of the arguments; all are required strings
 * @param write        true when it changes the environment
 * @param requiredRole role the calling human needs
 * @param action       implementation; throws {@link IllegalArgumentException} on bad arguments
 */
public record OpsTool(String name, String description, List<String> parameters, boolean write,
                      Role requiredRole, BiFunction<Caller, JsonNode, String> action) {

    /**
     * Converts to the LangChain4j description that is sent to the model.
     *
     * @return tool specification
     */
    public ToolSpecification specification() {
        JsonObjectSchema.Builder schema = JsonObjectSchema.builder();
        parameters.forEach(schema::addStringProperty);
        return ToolSpecification.builder().name(name).description(description)
                .parameters(schema.required(parameters).additionalProperties(false).build()).build();
    }

    /**
     * Checks model-produced arguments.
     *
     * @param args parsed arguments
     * @return true when exactly the declared string arguments are present
     */
    public boolean acceptsArguments(JsonNode args) {
        return args.size() == parameters.size()
                && parameters.stream().allMatch(p -> args.path(p).isString() && !args.path(p).asString().isBlank());
    }

    /**
     * Runs the tool. Only {@link dev.itops.demo.security.toolguard.ToolGuard} should call this.
     *
     * @param caller human on whose behalf the agent acts
     * @param args   checked arguments
     * @return JSON output
     */
    public String execute(Caller caller, JsonNode args) {
        return action.apply(caller, args);
    }
}
