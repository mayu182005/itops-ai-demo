package dev.itops.demo.security.toolguard;

/** Effect of a command on the IT environment, from harmless to dangerous. */
public enum CommandImpact {
    /** Only reads. */
    READ_ONLY,
    /** Changes state, or is unknown. */
    MUTATING,
    /** Can destroy data or stop a system. */
    DESTRUCTIVE
}
