package dev.itops.demo.identity;

import java.util.Collection;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;

/** Spring Security principal that carries the showcase {@link Caller}. */
public class DemoUser extends User {

    private static final long serialVersionUID = 1L;

    private final transient Caller caller;

    /**
     * Creates a principal.
     *
     * @param caller      showcase identity
     * @param password    encoded password
     * @param authorities Spring authorities derived from the roles
     */
    public DemoUser(Caller caller, String password, Collection<? extends GrantedAuthority> authorities) {
        super(caller.userId(), password, authorities);
        this.caller = caller;
    }

    /**
     * Returns the showcase identity.
     *
     * @return the caller
     */
    public Caller caller() {
        return caller;
    }
}
