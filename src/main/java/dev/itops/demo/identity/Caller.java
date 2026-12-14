package dev.itops.demo.identity;

import java.util.Set;

/**
 * The authenticated human on whose behalf the AI acts.
 *
 * <p>The tenant always comes from here, never from a request body or from model output.
 * A model therefore cannot be talked into reading another tenant's data.
 *
 * @param userId   login name
 * @param tenantId tenant (called "client" in many IT operations platforms)
 * @param roles    granted roles
 */
public record Caller(String userId, String tenantId, Set<Role> roles) {

    /** Defensive copy. */
    public Caller {
        roles = Set.copyOf(roles);
    }

    /**
     * Tells whether a role is granted.
     *
     * @param role role to look for
     * @return true when granted
     */
    public boolean has(Role role) {
        return roles.contains(role);
    }
}
