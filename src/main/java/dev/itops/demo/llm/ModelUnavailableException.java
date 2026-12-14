package dev.itops.demo.llm;

/** The model provider could not be reached or refused the request. */
public class ModelUnavailableException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /**
     * Creates the exception.
     *
     * @param cause provider error
     */
    public ModelUnavailableException(Throwable cause) {
        super("The model provider is not available", cause);
    }
}
