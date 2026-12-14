package dev.itops.demo.llm;

import dev.langchain4j.agent.tool.ToolExecutionRequest;
import dev.langchain4j.data.message.AiMessage;
import dev.langchain4j.data.message.ChatMessage;
import dev.langchain4j.data.message.SystemMessage;
import dev.langchain4j.data.message.ToolExecutionResultMessage;
import dev.langchain4j.data.message.UserMessage;
import dev.langchain4j.model.chat.ChatModel;
import dev.langchain4j.model.chat.request.ChatRequest;
import dev.langchain4j.model.chat.response.ChatResponse;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * <b>Not a language model.</b> A rule-based stand-in that answers the prompts of this application from
 * the data in them, so that demos and tests run without network, cost or randomness.
 *
 * <p>Everything around the model is real in this mode: retrieval, embeddings, validation, the tool
 * loop, approvals and all security controls. Use {@code LLM_PROVIDER=ollama} for a free real model.
 */
public class OfflineChatModel implements ChatModel {

    private static final Pattern FENCED = Pattern.compile("<untrusted-\\w+ label=\"([^\"]*)\">\\n(.*?)\\n</untrusted", Pattern.DOTALL);
    private static final Pattern EVIDENCE = Pattern.compile("\\b(?:ALT|CHG|LOG)-\\d+\\b");

    private final JsonMapper json;

    /**
     * Creates the stand-in.
     *
     * @param json JSON mapper
     */
    public OfflineChatModel(JsonMapper json) {
        this.json = json;
    }

    @Override
    public ChatResponse doChat(ChatRequest request) {
        String system = request.messages().stream().filter(SystemMessage.class::isInstance)
                .map(m -> ((SystemMessage) m).text()).findFirst().orElse("");
        List<ChatMessage> messages = request.messages();
        String task = system.lines().findFirst().orElse("").replace("TASK: ", "");
        AiMessage answer = switch (task) {
            case "incident-summary" -> AiMessage.from(summary(userText(messages)));
            case "knowledge-answer" -> AiMessage.from(knowledge(messages));
            case "similar-incidents" -> AiMessage.from(similarIncidents(userText(messages)));
            case "workflow-generation" -> AiMessage.from(workflow(userText(messages)));
            case "root-cause" -> rootCause(messages);
            default -> AiMessage.from(warRoom(task, userText(messages)));
        };
        return ChatResponse.builder().aiMessage(answer).build();
    }

    private String summary(String text) {
        JsonNode ticket = json.readTree(fenced(text, "ticket"));
        List<String> comments = new ArrayList<>();
        ticket.path("comments").forEach(c -> comments.add(c.asString()));
        String all = (ticket.path("subject").asString() + comments).toLowerCase();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("headline", ticket.path("subject").asString());
        out.put("impact", ticket.path("ciName").asString() + ": " + comments.getFirst());
        out.put("timeline", comments);
        out.put("severity", all.contains("many customers") ? "SEV1" : all.contains("disk") ? "SEV3" : "SEV2");
        out.put("category", all.contains("disk") ? "STORAGE" : all.contains("database") ? "DATABASE" : "APPLICATION");
        out.put("nextSteps", List.of("Review recent changes of " + ticket.path("ciName").asString(), "Confirm current health metrics"));
        return json.writeValueAsString(out);
    }

    private static String knowledge(List<ChatMessage> messages) {
        String question = ((UserMessage) messages.getLast()).singleText().toLowerCase();
        Set<String> words = Arrays.stream(question.split("\\W+")).filter(w -> w.length() > 3).collect(Collectors.toSet());
        Matcher m = FENCED.matcher(userText(messages));
        List<String> sentences = new ArrayList<>();
        while (m.find()) {
            for (String s : m.group(2).split("(?<=\\.)\\s+")) {
                sentences.add(s.strip() + " [" + m.group(1) + "]");
            }
        }
        Comparator<String> byOverlap = Comparator.comparingLong(s -> -overlap(words, s));
        List<String> best = sentences.stream().filter(s -> overlap(words, s) >= 2).sorted(byOverlap).limit(2).toList();
        return best.isEmpty() ? "NO_ANSWER" : String.join(" ", best);
    }

    /** Repeats the first sentence of each usable resolution, in retrieval order, with its citation. */
    private String similarIncidents(String text) {
        Matcher m = FENCED.matcher(text);
        List<String> advice = new ArrayList<>();
        while (m.find() && advice.size() < 2) {
            if (!m.group(1).startsWith("PIR-") || !m.group(2).startsWith("{")) {
                continue;
            }
            JsonNode review = json.readTree(m.group(2));
            String resolution = review.path("resolution").asString();
            if (!resolution.isBlank() && !resolution.startsWith(GuardedSession.QUARANTINED)) {
                advice.add("On " + review.path("ciName").asString() + ": " + resolution.split("(?<=\\.)\\s+")[0]
                        + " [" + m.group(1) + "]");
            }
        }
        return advice.isEmpty() ? "NO_ANSWER" : "Similar incidents were resolved before. " + String.join(" ", advice);
    }

    private static long overlap(Set<String> words, String sentence) {
        String lower = sentence.toLowerCase();
        return words.stream().filter(lower::contains).count();
    }

    /** The first attempt forgets the approval step on purpose, to show the repair loop. */
    private String workflow(String text) {
        boolean repaired = text.contains("VALIDATION_ERRORS");
        boolean cleanup = text.toLowerCase().contains("disk") || text.toLowerCase().contains("clean");
        String check = cleanup ? "df -h" : "systemctl status app";
        String change = cleanup ? "/opt/ops/archive-reports --older-than 30d" : "systemctl restart app";
        List<Map<String, String>> steps = new ArrayList<>();
        steps.add(step("check", "SCRIPT", check, repaired ? "approve" : "change", "notify"));
        if (repaired) {
            steps.add(step("approve", "APPROVAL", "Approve: " + change, "change", "notify"));
        }
        steps.add(step("change", "SCRIPT", change, "notify", "notify"));
        steps.add(step("notify", "NOTIFY", "Workflow finished", "END", "END"));
        return json.writeValueAsString(Map.of("name", cleanup ? "disk-cleanup" : "service-recovery", "steps", steps));
    }

    private static Map<String, String> step(String id, String type, String command, String next, String onFailure) {
        Map<String, String> s = new LinkedHashMap<>();
        s.put("id", id);
        s.put("type", type);
        s.put("command", command);
        s.put("next", next);
        s.put("onFailure", onFailure);
        return s;
    }

    /** Follows a fixed investigation order: one tool call per turn, then the conclusion. */
    private AiMessage rootCause(List<ChatMessage> messages) {
        Map<String, String> results = new LinkedHashMap<>();
        for (ChatMessage m : messages) {
            if (m instanceof ToolExecutionResultMessage r) {
                results.put(r.toolName(), fenced(r.text(), r.toolName()));
            }
        }
        Matcher id = Pattern.compile("INC-\\d+").matcher(userText(messages));
        String ticketId = id.find() ? id.group() : "unknown";
        String ci = "unknown";
        if (results.containsKey("get_ticket") && results.get("get_ticket").startsWith("{")) {
            ci = json.readTree(results.get("get_ticket")).path("ciName").asString("unknown");
        }
        String ciArgs = json.writeValueAsString(Map.of("ciName", ci));
        Map<String, String> plan = new LinkedHashMap<>();
        plan.put("get_ticket", json.writeValueAsString(Map.of("ticketId", ticketId)));
        plan.put("list_alerts", "{}");
        for (String tool : List.of("get_topology", "get_recent_changes", "search_logs", "query_metrics")) {
            plan.put(tool, ciArgs);
        }
        for (Map.Entry<String, String> p : plan.entrySet()) {
            if (!results.containsKey(p.getKey())) {
                return AiMessage.from(ToolExecutionRequest.builder().id("call-" + p.getKey())
                        .name(p.getKey()).arguments(p.getValue()).build());
            }
        }
        Matcher change = Pattern.compile("CHG-\\d+").matcher(results.get("get_recent_changes"));
        boolean changed = change.find();
        Set<String> evidence = new LinkedHashSet<>();
        for (String tool : List.of("get_recent_changes", "search_logs")) {
            EVIDENCE.matcher(results.get(tool)).results().forEach(r -> evidence.add(r.group()));
        }
        EVIDENCE.matcher(alertsOf(results.get("list_alerts"), ci)).results().forEach(r -> evidence.add(r.group()));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rootCause", changed ? "Change " + change.group() + " on " + ci + " preceded the failure; logs show the matching symptom"
                : "No recent change on " + ci + "; cause not established");
        out.put("confidence", changed ? 0.85 : 0.3);
        out.put("evidence", evidence);
        out.put("action", changed ? Map.of("tool", "rollback_change", "target", change.group()) : Map.of("tool", "none", "target", ""));
        return AiMessage.from(json.writeValueAsString(out));
    }

    private String alertsOf(String alertsJson, String ci) {
        StringBuilder ids = new StringBuilder();
        if (alertsJson.startsWith("[")) {
            json.readTree(alertsJson).forEach(a -> {
                if (a.path("ciName").asString().equals(ci)) {
                    ids.append(a.path("id").asString()).append(' ');
                }
            });
        }
        return ids.toString();
    }

    private static String warRoom(String task, String text) {
        List<String> alerts = EVIDENCE.matcher(text).results().map(r -> r.group()).filter(s -> s.startsWith("ALT")).distinct().toList();
        List<String> changes = EVIDENCE.matcher(text).results().map(r -> r.group()).filter(s -> s.startsWith("CHG")).distinct().toList();
        String cited = alerts.stream().map(a -> "[" + a + "]").collect(Collectors.joining(" "));
        return switch (task) {
            case "warroom-impact" -> "Customer-facing services in this alert group are degraded " + cited + ".";
            case "warroom-cause" -> changes.isEmpty() ? "No change was found for this alert group " + cited + "."
                    : "The most likely trigger is [" + changes.getFirst() + "], which precedes the alerts " + cited + ".";
            default -> "We are aware of a disruption and are working on it " + cited + ".";
        };
    }

    private static String fenced(String text, String label) {
        Matcher m = FENCED.matcher(text);
        while (m.find()) {
            if (m.group(1).equals(label)) {
                return m.group(2);
            }
        }
        return "";
    }

    private static String userText(List<ChatMessage> messages) {
        return messages.stream().filter(UserMessage.class::isInstance).map(m -> ((UserMessage) m).singleText())
                .collect(Collectors.joining("\n"));
    }
}
