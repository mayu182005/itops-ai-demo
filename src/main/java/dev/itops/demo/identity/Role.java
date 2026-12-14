package dev.itops.demo.identity;

/**
 * Roles are deliberately not hierarchical: an approver is not automatically an operator.
 * That keeps separation of duties possible.
 */
public enum Role {
    /** May read operational data and run read-only AI features. */
    VIEWER,
    /** May additionally propose changes. */
    OPERATOR,
    /** May approve a change that somebody else proposed. */
    APPROVER
}
