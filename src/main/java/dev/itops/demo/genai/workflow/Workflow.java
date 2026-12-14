package dev.itops.demo.genai.workflow;

import java.util.List;

/**
 * Generated automation.
 *
 * @param name  name
 * @param steps steps; execution starts at the first one
 */
public record Workflow(String name, List<Step> steps) {

    /** Target that ends the workflow. */
    public static final String END = "END";

    /**
     * One step.
     *
     * @param id        unique id
     * @param type      SCRIPT, APPROVAL or NOTIFY
     * @param command   shell command or message
     * @param next      step after success, or END
     * @param onFailure step after failure, or END
     */
    public record Step(String id, String type, String command, String next, String onFailure) {
    }
}
