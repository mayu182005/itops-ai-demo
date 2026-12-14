package dev.itops.demo.security.injection;

/** Thrown when text typed by the caller, or a model answer, violates the prompt policy. */
public class PromptBlockedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /**
     * Creates the exception.
     *
     * @param reason explanation that is safe to show to the caller
     */
    public PromptBlockedException(String reason) {
        super(reason);
    }
}
