package dev.itops.demo.api;

import dev.itops.demo.agentic.rca.RootCauseAgent;
import dev.itops.demo.agentic.remediation.RemediationPlan;
import dev.itops.demo.agentic.remediation.RemediationService;
import dev.itops.demo.agentic.warroom.WarRoomService;
import dev.itops.demo.domain.OperationsStore;
import dev.itops.demo.identity.DemoUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** REST API of the Agentic AI use cases. */
@RestController
@RequestMapping("/api/agents")
@Tag(name = "2. Agentic AI")
public class AgentController {

    private final RootCauseAgent rootCause;
    private final RemediationService remediation;
    private final WarRoomService warRoom;
    private final OperationsStore store;

    /**
     * Creates the controller.
     *
     * @param rootCause   root-cause agent
     * @param remediation remediation
     * @param warRoom     war room
     * @param store       simulated back end
     */
    public AgentController(RootCauseAgent rootCause, RemediationService remediation, WarRoomService warRoom, OperationsStore store) {
        this.rootCause = rootCause;
        this.remediation = remediation;
        this.warRoom = warRoom;
        this.store = store;
    }

    /**
     * Investigates.
     *
     * @param user user
     * @param id   ticket number
     * @return report and trace
     */
    @PostMapping("/root-cause/{id}")
    @Operation(summary = "Agentic 1: investigate the root cause")
    RootCauseAgent.Investigation investigate(@AuthenticationPrincipal DemoUser user, @PathVariable String id) {
        return rootCause.investigate(user.caller(), id);
    }

    /**
     * Proposes.
     *
     * @param user user
     * @param id   ticket number
     * @return plan
     */
    @PostMapping("/remediation/propose/{id}")
    @Operation(summary = "Agentic 2a: propose a remediation (OPERATOR)")
    RemediationPlan propose(@AuthenticationPrincipal DemoUser user, @PathVariable String id) {
        return remediation.propose(user.caller(), id);
    }

    /**
     * Reads.
     *
     * @param user user
     * @param id   plan id
     * @return plan
     */
    @GetMapping("/remediation/{id}")
    @Operation(summary = "Agentic 2b: read a plan")
    RemediationPlan plan(@AuthenticationPrincipal DemoUser user, @PathVariable String id) {
        return remediation.get(user.caller(), id);
    }

    /**
     * Approves.
     *
     * @param user user
     * @param id   plan id
     * @return finished plan
     */
    @PostMapping("/remediation/{id}/approve")
    @Operation(summary = "Agentic 2c: approve, execute and verify (APPROVER, second person)")
    RemediationPlan approve(@AuthenticationPrincipal DemoUser user, @PathVariable String id) {
        return remediation.approve(user.caller(), id);
    }

    /**
     * Rejects.
     *
     * @param user user
     * @param id   plan id
     * @return rejected plan
     */
    @PostMapping("/remediation/{id}/reject")
    @Operation(summary = "Agentic 2d: reject (APPROVER)")
    RemediationPlan reject(@AuthenticationPrincipal DemoUser user, @PathVariable String id) {
        return remediation.reject(user.caller(), id);
    }

    /**
     * Opens a war room.
     *
     * @param user user
     * @return briefing
     */
    @PostMapping("/war-room")
    @Operation(summary = "Agentic 3: multi-agent war room")
    WarRoomService.Briefing warRoom(@AuthenticationPrincipal DemoUser user) {
        return warRoom.open(user.caller());
    }

    /**
     * Restores the simulated environment.
     *
     * @return confirmation
     */
    @PostMapping("/demo/reset")
    @PreAuthorize("hasRole('OPERATOR')")
    @Operation(summary = "Reset the simulated environment")
    Map<String, String> reset() {
        store.reset();
        return Map.of("status", "reset");
    }
}
