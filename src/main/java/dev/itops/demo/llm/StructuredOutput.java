package dev.itops.demo.llm;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/**
 * Turns model text into checked Java objects.
 *
 * <p>A model answer is a proposal. It is parsed, validated by Java code and, when wrong, sent back
 * together with the error list. After {@value #MAX_REPAIRS} repairs the request fails.
 */
@Component
public class StructuredOutput {

    /** How often the model may correct its answer. */
    public static final int MAX_REPAIRS = 2;

    private final JsonMapper json;

    /**
     * Creates the helper.
     *
     * @param json JSON mapper
     */
    public StructuredOutput(JsonMapper json) {
        this.json = json;
    }

    /**
     * Asks until the answer is valid.
     *
     * @param session   prepared conversation
     * @param type      target type
     * @param validator returns problems; an empty list means valid
     * @param <T>       target type
     * @return valid answer with the history of corrections
     * @throws InvalidModelOutputException when the answer stays invalid
     */
    public <T> Result<T> ask(GuardedSession session, Class<T> type, Function<T, List<String>> validator) {
        List<List<String>> corrections = new ArrayList<>();
        for (int attempt = 0; ; attempt++) {
            List<String> errors;
            try {
                T value = parse(session.ask(), type);
                errors = validator.apply(value);
                if (errors.isEmpty()) {
                    return new Result<>(value, corrections);
                }
            } catch (JacksonException e) {
                errors = List.of("answer is not valid JSON of the requested shape");
            }
            if (attempt == MAX_REPAIRS) {
                throw new InvalidModelOutputException("Model output stayed invalid: " + errors);
            }
            corrections.add(errors);
            session.addSystemFeedback("VALIDATION_ERRORS:\n" + String.join("\n", errors) + "\nReturn the complete corrected JSON only.");
        }
    }

    /**
     * Parses an answer, tolerating a Markdown fence or text around the JSON object.
     *
     * @param text model answer
     * @param type target type
     * @param <T>  target type
     * @return parsed object
     */
    public <T> T parse(String text, Class<T> type) {
        int from = text.indexOf('{');
        int to = text.lastIndexOf('}');
        return json.readValue(from >= 0 && to > from ? text.substring(from, to + 1) : "!", type);
    }

    /**
     * Validated answer.
     *
     * @param value       answer
     * @param corrections problems found in earlier attempts
     * @param <T>         answer type
     */
    public record Result<T>(T value, List<List<String>> corrections) {
    }

    /** The model did not produce a valid answer. */
    public static class InvalidModelOutputException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        /**
         * Creates the exception.
         *
         * @param message problem
         */
        public InvalidModelOutputException(String message) {
            super(message);
        }
    }
}
