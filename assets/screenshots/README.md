# CORVUS in pictures

Every page of the GUI. The pictures are taken by a script from an invented lab engagement, so none
shows a real network: `npm run screenshots` in `gui/` retakes them and rewrites this page.

## Workspace: live topology, mission and inline approvals

The graph of what has been found, the mission's state and next step, and the assistant's console with the plan that waits for approval.

![Workspace: live topology, mission and inline approvals](workspace.png)

## Workspace: host details

A host selected on the graph: what the scans and the directory say of it, the accounts held that are administrator there, its ports, what is not covered yet, its findings and the credentials that work on it.

![Workspace: host details](workspace-host.png)

## Workspace: exploration and dead-end ledger

What was tried on each host and how it ended. Ruled-out paths are kept, so a new session does not try them again.

![Workspace: exploration and dead-end ledger](workspace-exploration.png)

## Multi-thread chat and the Murder of Crows

Threads, the assistant's turn with its tool calls, the workers it sent out, and the approval bar.

![Multi-thread chat and the Murder of Crows](chat.png)

## Plans: approval queue and history

Every plan with the addresses it will run against, what the scope policy trimmed, and each step's command and result.

![Plans: approval queue and history](plans.png)

## Relay: NTLM relay listeners

A listener that is up, the coercion fired at it, and what the relayed login wrote to the directory, each with how to revert it.

![Relay: NTLM relay listeners](relay.png)

## Left open: changes still in place

Changes made to the target that have not been undone, each with its revert command, and those a later plan closed.

![Left open: changes still in place](left-open.png)

## Paths: routes to domain admin

Routes from the accounts held to domain admin, computed from the directory collection, each step with its ATT&CK technique and the tool that takes it.

![Paths: routes to domain admin](paths.png)

## Depot: encrypted credentials

Passwords, hashes, Kerberos tickets, certificates and files, with where each was found and where it works. Values stay hidden until revealed.

![Depot: encrypted credentials](depot.png)

## Cracking: hashcat runs

The hashes the depot holds by type, and the hashcat runs with the accounts they recovered.

![Cracking: hashcat runs](cracking.png)

## Coverage: what was tested and what was not

The ranges swept, each host's port scans and identified services, and the gaps that keep the verdict at **not covered**.

![Coverage: what was tested and what was not](coverage.png)

## Advisories: CISA KEV and EPSS matches

Known-exploited vulnerabilities matched against the services found, marked by whether the version matched or only the product.

![Advisories: CISA KEV and EPSS matches](advisories.png)

## Findings: bound to evidence

Each finding quotes the tool output it rests on. The operator confirms or dismisses; a retest records the fix.

![Findings: bound to evidence](findings.png)

## Evidence: hash-chained log

Every plan, approval, step, finding, autonomy change and assistant tool call, in an append-only log whose chain is verified.

![Evidence: hash-chained log](evidence.png)

## Scope: engagements and their limits

The engagements on this machine, and the active one's ranges, domains, hard exclusions, and login-only and passive-only tiers.

![Scope: engagements and their limits](scope.png)

## Scope: egress and VPN

The VPN profiles of the engagement, the chain built from them, and the gate's state.

![Scope: egress and VPN](scope-egress.png)

## Network: egress lock and reachability

Tool traffic locked to one adapter by a default-drop firewall, the VPN chain's state, and the scope set against what is routed.

![Network: egress lock and reachability](network.png)

## Network: pivots (Perches)

A ligolo tunnel through a dual-homed host, limited to the ranges it may carry, and a second hop that waits for the operator.

![Network: pivots (Perches)](network-pivots.png)

## Autonomy: levels, budget and mandates

The four levels, the assistant's spend against its cap, and the signed mandates that say what may run unattended, where, and until when.

![Autonomy: levels, budget and mandates](autonomy.png)

## Assistant: one model for Raven, one for the crows

The planner's model and the workers' model, side by side, with the per-worker limits.

![Assistant: one model for Raven, one for the crows](assistant.png)

## Assistant: providers

Subscriptions, API keys and local engines, the switch that allows third-party providers, and one provider's settings.

![Assistant: providers](assistant-providers.png)

## Assistant: local engine

The bundled Ollama engine with its models by GPU size, and the ports of this machine the assistant may reach.

![Assistant: local engine](assistant-local.png)

## Lab: Ludus ranges

A deployed Ludus range drawn from its config: the router, the VLAN, and each VM's template, size, address, domain role and power state.

![Lab: Ludus ranges](lab.png)
