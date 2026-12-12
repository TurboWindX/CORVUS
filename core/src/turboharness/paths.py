"""Routes from what the harness can act as now to domain admin, computed from stored data.

This is read-only. It sends nothing, touches no target, and changes no state: it reads the
directory layer (a SharpHound collection) and the depot (which credentials are held), and works
out the shortest sequences of steps that would reach a domain administrator. It is the map, not
the drive: each step says what it would take, which harness tool takes it and with what, and
nothing here runs any of it.

What it can see, because SharpHound collected it:

  - already          a held account is tier zero already
  - member_of        reaching a principal that nested-belongs to a tier-zero group
  - admin_to         a principal is local administrator on a computer (run code there)
  - session          a credential is exposed on a computer we would control (dump it)
  - kerberoast       a user has an SPN: request its ticket and crack it
  - asrep            a user does not require pre-auth: request the AS-REP and crack it
  - unconstrained    an account whose key we would hold delegates without constraint (coerce a DC
                     to a listener that decrypts the ticket it sends)
  - the rights on every object (the ACL method): who may write to a user, a group, a computer,
    the domain object or a group policy, read a LAPS password, or add members to a group

and, for each right, the step that takes it:

  acl_shadowcred  write on a user or a computer   -> shadowcred (reverted in the same run)
  acl_roast       write on a user's SPN           -> dacl targeted_kerberoast, then crack
  acl_reset       reset a user's password         -> no tool: it cannot be undone
  acl_addmember   write on a group                -> dacl add_group_member
  acl_grant       owner, or write to the DACL     -> dacl grant_rights (full control)
  acl_dcsync      write on the domain object      -> dacl grant_rights DCSync, then dcsync
  dcsync          the replication rights already  -> dcsync
  laps            read a computer's LAPS password -> ldap_enum laps (local administrator there)
  gmsa            read a managed service account's password (ReadGMSAPassword) -> ldap_enum gmsa
  rbcd            write on a computer             -> delegation rbcd + a service ticket (not usable yet)
  gpo             write on a group policy         -> gpo_abuse (the write stays; cleanup takes it off)

Three kinds of node are not principals and are folded away when a route is shown: "AUTH" (a
domain account to authenticate with), "FULL:" (full control of the object after it) and
"ADMIN:" (domain admin of the domain after it). "HOST:" before a computer is code running on
that computer; the computer's own node is its machine account, which is a lesser thing.

No roasting step is drawn to an account whose password the directory generates (a managed service
account, a machine account): the ticket comes back, and its key is random and does not crack. The
way to such an account is to read its password where the right is held, or a key credential.

Of the routes found only MAX_PATHS are shown, and they are chosen so that every first step has a
route before any first step has two: twenty routes that all begin with the same dump or the same
hash to crack are one bet, and the route that begins elsewhere is the one to know when it fails.

What it does NOT see: anything the collector was not asked for. When the collection carries no
rights (the ACL method was off) it says so, and a result of "no route found" means no route over
what was collected, not that none exists.
"""

from __future__ import annotations

from collections import deque

# One entry per edge type: a sentence for what the step needs (with {src}/{dst} filled in), the
# action class it would fall under, and its MITRE ATT&CK technique id (plain strings, no import
# dependency on turboharness.knowledge; the assistant can look them up with knowledge_lookup and
# a finding can cite them).
EDGE = {
    "already": ("{dst} is already tier zero: the held credential is domain admin.", "passive", ""),
    "member_of": ("{dst} nested-belongs to a tier-zero group.", "passive", ""),
    "member": ("{src} is a member of {dst}.", "passive", ""),
    "sid_history": ("{src} carries {dst} in its SID history: it speaks with {dst}'s rights.", "passive", "T1134.005"),
    "admin_to": ("Run code on {dst} as {src} (local administrator there).", "intrusive", "T1021.002"),
    "session": ("Dump credentials on {src} (controlled) to take {dst}'s, whose session is on it.", "intrusive", "T1003.001"),
    "kerberoast": ("Request {dst}'s service ticket and crack it.", "intrusive", "T1558.003"),
    "asrep": ("Request {dst}'s AS-REP (no pre-auth) and crack it.", "intrusive", "T1558.004"),
    "unconstrained": ("With the key of {src}'s account (it delegates without constraint), coerce {dst} to authenticate to a listener that decrypts the ticket it sends: {dst}'s own TGT.", "intrusive", "T1558"),
    "acl_shadowcred": ("With write rights on {dst}, add a key credential to it, authenticate, and remove the key: {dst}'s NT hash.", "intrusive", "T1556"),
    "acl_roast": ("With write rights on {dst}, set a temporary SPN on it, roast the ticket, remove the SPN, and crack the hash.", "intrusive", "T1558.003"),
    "acl_reset": ("With rights on {dst}, reset its password. This cannot be undone: the old password is lost.", "intrusive", "T1098"),
    "acl_addmember": ("With write rights on the group {dst}, add {src} to it.", "intrusive", "T1098"),
    "acl_grant": ("With {src}'s rights on {dst} (its owner, or able to write its DACL), grant full control over it.", "intrusive", "T1222"),
    "acl_dcsync": ("With {src}'s rights on the domain object, grant the replication rights and dump every hash (DCSync).", "intrusive", "T1003.006"),
    "dcsync": ("{src} holds the replication rights on the domain: dump every hash (DCSync).", "intrusive", "T1003.006"),
    "laps": ("Read {dst}'s LAPS password: a local administrator on it.", "active_safe", "T1552"),
    "gmsa": ("As {src}, which holds ReadGMSAPassword on {dst}, read {dst}'s managed password: its NT hash and keys.", "active_safe", "T1555"),
    "rbcd": ("With write rights on {dst}, let an account of ours act on its behalf, request a service ticket as an administrator of it, use the ticket, and take the right back off.", "intrusive", "T1558"),
    "allowed_to_act": ("{dst} already lets {src} act on its behalf: request a service ticket as an administrator of it, and use the ticket.", "intrusive", "T1558"),
    "constrained": ("{dst} trusts {src} to delegate for it: request a service ticket as an administrator of it, and use the ticket.", "intrusive", "T1558"),
    "gpo": ("With write rights on the group policy {policy}, change what it does on the computer {dst}.", "intrusive", "T1484.001"),
}

# The harness call that takes each edge: the tool, what it is given (filled in from the directory
# where it can be), what the caller still has to supply, what comes after it, and whether the
# harness can run the whole edge today. Nothing here names a flag or an option of a tool: that is
# the tools' business (and tests/test_tool_usage.py's).
TAKEN_BY = {
    "admin_to": ("secretsdump", {}, ("host",), (), True),
    "session": ("lsass", {}, ("host",), (), True),
    "kerberoast": ("kerberoast", {}, ("dc_ip", "credential_id"), ("crack",), True),
    "asrep": ("recon_asrep", {}, ("domain_controller",), ("crack",), True),
    "acl_shadowcred": ("shadowcred", {}, ("dc_ip", "credential_id"), (), True),
    "acl_roast": ("dacl", {"operation": "targeted_kerberoast"}, ("dc_ip", "credential_id"), ("crack",), True),
    # the writes a route builds on are KEPT, and the step says what takes them off: a right that is
    # put back in the same run is gone before the next plan could use it
    "acl_addmember": ("dacl", {"operation": "add_group_member", "keep": True}, ("dc_ip", "credential_id"), ("remove_group_member",), True),
    "acl_grant": ("dacl", {"operation": "grant_rights", "right": "FullControl", "keep": True}, ("dc_ip", "credential_id"), ("remove_rights",), True),
    "acl_dcsync": ("dacl", {"operation": "grant_rights", "right": "DCSync", "keep": True}, ("dc_ip", "credential_id"), ("dcsync", "remove_rights"), True),
    "dcsync": ("dcsync", {}, ("dc_ip", "credential_id"), (), True),
    "laps": ("ldap_enum", {"module": "laps"}, ("dc_ip", "credential_id"), (), True),
    # one run reads every managed password the login may read: the module takes no target
    "gmsa": ("ldap_enum", {"module": "gmsa"}, ("dc_ip", "credential_id"), (), True),
    # the capture is a relay scenario (relay:krbrelayx) since 2026-12-12: the listener is started with
    # the delegating account's key, the coercion is its own act, and stopping it stores the tickets
    "unconstrained": ("relay_start", {"scenario": "krbrelayx"}, ("relay_target", "listener_ip", "credential_id"),
                      ("relay_coerce", "relay_stop", "secretsdump"), False),
    "rbcd": ("delegation", {"operation": "rbcd", "keep": True}, ("dc_ip", "credential_id", "delegate_from"), ("delegation", "remote_exec", "rbcd_remove"), False),
    "allowed_to_act": ("delegation", {"operation": "constrained"}, ("dc_ip", "credential_id", "impersonate"), ("remote_exec",), False),
    "constrained": ("delegation", {"operation": "constrained"}, ("dc_ip", "credential_id", "impersonate"), ("remote_exec",), False),
    # the write stays (the task runs when the policy is next applied); gpo_abuse with operation
    # cleanup and the same arguments removes it. The command is never filled in by the directory.
    "gpo": ("gpo_abuse", {"operation": "add", "scope": "computer"}, ("dc_ip", "command", "credential_id"), ("remote_exec",), True),
    "acl_reset": ("", {}, (), (), False),
}
NOT_AUTOMATED = {
    "unconstrained": "the capture is built (relay_start with scenario krbrelayx, relay_coerce, then relay_stop stores the tickets) and so is using a captured ticket (secretsdump or remote_exec by ticket_id); what makes the coerced host use Kerberos towards the listener (a service principal name and a DNS record for it) is set by hand, and none of it has run against a real domain controller",
    "rbcd": "the write runs and is kept; a service ticket is then requested (delegation, constrained, as that account) and used: using the service ticket is built for psexec, smbexec and wmiexec, and has never run against a domain controller",
    "allowed_to_act": f"a service ticket is requested and used: using the service ticket (pass-the-ticket) is built for psexec, smbexec and wmiexec, and has never run against a domain controller",
    "constrained": f"a service ticket is requested and used: using the service ticket (pass-the-ticket) is built for psexec, smbexec and wmiexec, and has never run against a domain controller",
    "acl_reset": "a password reset is not offered: the old password cannot be brought back",
}
# What the caller has to supply for the named arguments.
TO_SUPPLY = {
    "dc_ip": "the address of a domain controller of that domain",
    "domain_controller": "the address of a domain controller of that domain",
    "credential_id": "a loot id of an item the depot holds for the account we act as",
    "host": "the address of that computer (scan it, or resolve its name) if it is not scanned yet",
    "delegate_from": "an account of ours with a service principal name, its secret in the depot: a machine account (addcomputer, where the quota allows) or a service account already held",
    "impersonate": "an account that is administrator on the target computer",
    "relay_target": "the address of a domain controller of that domain (the listener asks it for nothing but Kerberos)",
    "listener_ip": "the address of the runner, which the coerced host must be able to reach",
    "command": "the one command the task runs on every computer the policy reaches. It is required: the tool's own default would add a local administrator with a public password",
}
# The edges that write to the directory and put it back in the same run, and those that write and
# are KEPT (a later step uses what they gave; the step's `then` ends with what takes it off).
WRITES = {"acl_shadowcred", "acl_roast"}
LEFT_OPEN = {"acl_grant", "acl_addmember", "acl_dcsync", "rbcd", "gpo"}

HOST, FULL, ADMIN = "HOST:", "FULL:", "ADMIN:"
MAX_NODES = 40000  # guards against a pathological collection
MAX_PATHS = 13  # 12 until 2026-12-10: the group-policy route became one the harness can run, and the
               # runnable routes are what gives way when the leads' slots are held back
LEADS = 3  # routes the harness cannot run yet that are kept whatever else there is
KEEP = 5  # ways of reaching a node that are looked at, so that several routes come out per destination
CHAINS = 12  # routes kept per node while walking the ways back
MAX_DEPTH = 14
# The edges that are not steps: a route's first step is the first edge that is not one of these.
PASSIVE = {kind for kind, (_, action, _) in EDGE.items() if action == "passive"} | {"start"}


def _real(node: str) -> str:
    """The object id in a node, without what the node adds to it."""
    for prefix in (HOST, FULL, ADMIN):
        if node.startswith(prefix):
            return node[len(prefix):]
    return node


def _label(directory, node: str) -> str:
    if node == "AUTH":
        return "any domain account"
    if node.startswith(ADMIN):
        return f"domain admin of {directory.name(_real(node))}"
    return directory.name(_real(node))


def _generated(directory) -> set[str]:
    """The accounts whose password the directory generates: machine accounts and managed service
    accounts. Their keys are random, so a ticket roasted from one is not cracked offline.

    The directory layer keeps no flag for a managed service account, so one is told by what it does
    keep: a sAMAccountName that ends in "$", or a ReadGMSAPassword right on the object (the
    collector writes that right on nothing else). A `gmsa` or `msa` property is honoured where a
    collection carries one."""
    objects = directory.data["objects"]
    found = set()
    for sid, item in objects.items():
        sam = item.get("sam") or item.get("name", "").split("@")[0]
        if item["t"] == "computer" or sam.endswith("$") or item.get("gmsa") or item.get("msa"):
            found.add(sid)
    for obj, rights in directory.data.get("aces", {}).items():
        if obj in objects and any(right["r"] == "ReadGMSAPassword" for right in rights):
            found.add(obj)
    return found


def _roastable(directory) -> tuple[set[str], set[str]]:
    """The enabled users with a service principal name, apart from krbtgt: those whose ticket is
    worth cracking, and those whose password the directory generates."""
    generated = _generated(directory)
    spn = {sid for sid, item in directory.data["objects"].items()
           if item["t"] == "user" and item.get("enabled", True) and item.get("spn")
           and not item["name"].lower().startswith("krbtgt@")}
    return spn - generated, spn & generated


def _opening(steps) -> tuple[str, str]:
    """The first step of a route that is something to do: (kind, object). `steps` is the route as
    (kind, node) pairs. Routes with the same opening stand or fall together on that one step."""
    for kind, node in steps:
        if kind not in PASSIVE and node != "AUTH":
            return kind, _real(node)
    return "", ""


def _spread(items: list, room: int, opening) -> list:
    """`room` of the items, the best first as they came, taken so that every opening has one item
    before any opening has two, two before any has three, and so on."""
    queues: dict[tuple, deque] = {}
    for place, item in enumerate(items):
        queues.setdefault(opening(item), deque()).append((place, item))
    picked: list[tuple[int, object]] = []
    while len(picked) < room and any(queues.values()):
        for queue in queues.values():
            if queue and len(picked) < room:
                picked.append(queue.popleft())
    return [item for _, item in sorted(picked, key=lambda pair: pair[0])]


def _edges(directory, held_sids: set[str], addresses: dict[str, str]) -> dict[str, list[tuple[str, str]]]:
    """Adjacency as {node: [(neighbour, edge_type)]}, over what SharpHound collected.

    A synthetic node "AUTH" stands for "can authenticate to the domain": every held account
    reaches it for free, and from it the roasting steps are available (they need only a domain
    account, which we have the moment the depot holds one usable credential). "FULL:" before an
    object is full control of it, "HOST:" before a computer is code running there.
    """
    objects = directory.data["objects"]
    sessions = directory.data["sessions"]
    graph: dict[str, list[tuple[str, str]]] = {}

    def link(src: str, dst: str, kind: str) -> None:
        neighbours = graph.setdefault(src, [])
        if (dst, kind) not in neighbours:
            neighbours.append((dst, kind))

    # membership is not a step: a principal is everything its groups are
    for sid in list(objects):
        for group in directory.groups_of(sid):
            link(sid, group, "member")

    def on_host(computer: str, kind: str, principal: str) -> None:
        """Code running on a computer: who gets there by `kind` of edge, and what it opens."""
        link(principal, HOST + computer, kind)

    # admin_to: a principal is local admin on a computer -> code on that computer
    for computer, roles in directory.data["local"].items():
        for principal in roles.get("admin", []):
            on_host(computer, "admin_to", principal)
    for sid in list(objects):
        for computer in directory.admin_on(sid):
            on_host(computer, "admin_to", sid)

    dcs = [sid for sid, item in objects.items() if item["t"] == "computer" and item.get("dc")]
    for computer in dcs:
        # code on a domain controller is the domain: its machine account replicates it
        for domain, item in objects.items():
            if item["t"] == "domain" and _domain(item) == _domain(objects[computer]):
                link(HOST + computer, ADMIN + domain, "dcsync")
                link(computer, ADMIN + domain, "dcsync")
    for computer, principals in sessions.items():
        for principal in principals:
            if principal != computer:
                # session: controlling a computer exposes the credentials of accounts with a session on it
                link(HOST + computer, principal, "session")
    for sid, item in objects.items():
        if item.get("unconstrained") and not item.get("dc"):
            for dc in dcs:
                # the listener decrypts with the delegating account's key: held outright, or read
                # off the computer once code runs there
                link(sid, HOST + dc, "unconstrained")
                if item["t"] == "computer":
                    link(HOST + sid, HOST + dc, "unconstrained")

    # roasting: available to anyone who can authenticate
    for held in held_sids:
        link(held, "AUTH", "already")  # free move, not a real step (filtered out of the path)
    generated = _generated(directory)  # a random key: nothing roasted from these is cracked
    for sid, item in objects.items():
        if item["t"] != "user" or not item.get("enabled", True) or sid in generated:
            continue
        if item.get("spn") and not item["name"].lower().startswith("krbtgt@"):
            link("AUTH", sid, "kerberoast")
        if item.get("asrep"):
            link("AUTH", sid, "asrep")
    computers = [sid for sid, item in objects.items() if item["t"] == "computer"]

    # the rights on every object, as the collector resolved them (names: enumeration/acls.py)
    for obj, rights in directory.data["aces"].items():
        kind_of = objects.get(obj, {}).get("t", "")
        holders: dict[str, set[str]] = {}
        for right in rights:
            principal, what = right["p"], right["r"]
            holders.setdefault(what, set()).add(principal)
            if what in ("GenericAll", "GenericWrite"):
                link(principal, FULL + obj, "member")          # every write right there is, already
            elif what in ("Owns", "WriteOwner", "WriteDacl"):
                link(principal, FULL + obj, "acl_grant")       # one grant away from all of them
            # the narrow rights take exactly one step each, without going through full control
            elif what == "AddKeyCredentialLink" and kind_of in ("user", "computer"):
                link(principal, obj, "acl_shadowcred")
            elif what == "WriteSPN" and kind_of == "user" and obj not in generated:
                link(principal, obj, "acl_roast")
            elif what == "AddAllowedToAct" and kind_of == "computer":
                link(principal, HOST + obj, "rbcd")
            elif what in ("AddMember", "AddSelf") and kind_of == "group":
                link(principal, obj, "acl_addmember")
            if kind_of == "user" and what in ("GenericAll", "AllExtendedRights", "ForceChangePassword"):
                link(principal, obj, "acl_reset")
            if kind_of == "computer" and what == "ReadLAPSPassword":
                on_host(obj, "laps", principal)
            if what == "ReadGMSAPassword" and kind_of in ("user", "computer"):
                link(principal, obj, "gmsa")
                # the right is usually given to the computers that run the service: code on one of
                # them reads the password as its machine account
                for computer in computers:
                    if computer == principal or principal in directory.groups_of(computer):
                        link(HOST + computer, obj, "gmsa")
        if kind_of == "domain":
            for principal in holders.get("GetChanges", set()) & holders.get("GetChangesAll", set()):
                link(principal, ADMIN + obj, "dcsync")

    for obj, item in objects.items():
        kind_of, full = item["t"], FULL + obj
        if kind_of == "user":
            link(full, obj, "acl_shadowcred")
            if obj not in generated:
                link(full, obj, "acl_roast")
        elif kind_of == "computer":
            link(full, obj, "acl_shadowcred")                  # the machine account's hash
            link(full, HOST + obj, "rbcd")
            for actor in item.get("allowed_to_act", []) or []:
                link(actor, HOST + obj, "allowed_to_act")
            for target in item.get("delegates_to", []) or []:
                link(obj, HOST + target, "constrained")
        elif kind_of == "group":
            link(full, obj, "acl_addmember")
        elif kind_of == "domain":
            link(full, ADMIN + obj, "acl_dcsync")
        elif kind_of == "gpo":
            for computer in directory.gpo_reaches(obj):
                link(full, HOST + computer, "gpo")
        for old in item.get("sid_history", []) or []:
            link(obj, old, "sid_history")
    return graph


def _targets(directory, goal: str | None) -> tuple[set[str], str | None, str]:
    """The nodes that count as the destination, plus the resolved goal and a label."""
    if goal:
        sid = directory.find(goal)
        if sid is None:
            return set(), None, goal
        item = directory.data["objects"].get(sid, {})
        if item.get("t") == "group":
            members = set(directory.data["members"].get(sid, []))
            # members and anyone nested through this group
            reach = {s for s in directory.data["objects"] if sid in directory.groups_of(s)}
            return (members | reach | {sid}), sid, directory.name(sid)
        return {sid}, sid, directory.name(sid)
    zero = {sid for sid in directory.data["objects"] if directory.is_tier_zero(sid)}
    # and the three ways of being domain admin that are not a membership: the replication rights,
    # code on a domain controller, and a domain controller's machine account
    zero |= {ADMIN + sid for sid, item in directory.data["objects"].items() if item["t"] == "domain"}
    zero |= {HOST + sid for sid, item in directory.data["objects"].items() if item["t"] == "computer" and item.get("dc")}
    return zero, None, "domain admin (any tier-zero principal, a domain controller, or the replication rights)"


def escalation_paths(directory, held: dict[str, list[str]], goal: str | None = None,
                     addresses: dict[str, str] | None = None) -> dict:
    """Shortest routes from a held credential to the goal, over the collected edges.

    `held` is {sid: [loot ids]} as directory.held() returns it. `goal` is a name, SID or
    sAMAccountName; left out, the goal is domain admin. `addresses` maps a computer's SID to the
    address it was scanned at, for the steps that name a host. The result lists distinct routes,
    each a sequence of typed steps with the harness call that takes it, and names the blind spots
    so the reader knows what a "no route" answer does and does not mean.
    """
    rights = any(directory.data.get("aces", {}).values()) if directory.loaded else False
    note = (
        "Routes over group membership, local admin, sessions, roasting, unconstrained delegation and "
        + ("the rights collected on every object. " if rights else "")
        + "No step is run. Each step names the tool that takes it and what the caller still has to "
        "supply; a step with automated=false is a lead for the operator, not a plan to propose."
    )
    if not directory.loaded:
        return {"loaded": False, "paths": [], "note": "No directory data. Feed a SharpHound collection first."}
    held_sids = set(held)
    targets, goal_sid, goal_label = _targets(directory, goal)
    out: dict = {
        "loaded": True, "goal": goal_label, "held_accounts": len(held_sids),
        "blind_spots": _blind_spots(directory), "paths": [], "note": note,
    }
    if not held_sids:
        out["reason"] = "No usable credential in the depot. Collect or add one, then ask again."
        return out
    if goal and goal_sid is None:
        out["reason"] = f"No principal, group or computer matches '{goal}'."
        return out
    if not targets:
        out["reason"] = "No tier-zero principal in the collection to aim at."
        return out

    graph = _edges(directory, held_sids, addresses or {})
    if len(graph) > MAX_NODES:
        out["reason"] = "Collection too large to search here."
        return out

    out["paths"] = _search(directory, graph, held_sids, targets, held, addresses or {})
    if not out["paths"]:
        out["reason"] = "No route to the goal over what was collected. " + (
            "The collection carries no rights: collect with the ACL method and ask again."
            if not rights else "Collect what is listed under blind_spots, or look by hand.")
    return out


def _search(directory, graph, starts: set[str], targets: set[str], held: dict, addresses: dict) -> list[dict]:
    """Breadth-first from every start at once. Each node remembers KEEP ways of being reached, so
    several distinct routes come out per destination and not only the first one found -- the first
    is often the obvious one (a session to dump), and the others are the ones worth knowing.
    Routes the harness can run whole come first, then the short ones, then those that need no
    cracking; and two routes with the same steps are one. Where there are more routes than are
    shown, or than are kept for a node on the way, the ones kept are spread over their first
    steps (_spread), so that one opening shared by many routes does not leave out another."""
    routes: dict[tuple, dict] = {}

    def keep(chain: list[tuple[str, str]], reached: str) -> None:
        rendered = _render(directory, chain, reached=reached, held=held, addresses=addresses)
        signature = tuple((step["type"], step["sid"]) for step in rendered["steps"])
        routes.setdefault(signature, rendered)

    for start in starts:
        if start in targets:
            keep([(start, "already")], start)
    parents: dict[str, list[tuple[str, str]]] = {start: [(start, "start")] for start in starts}
    frontier, hops = list(starts), 0
    while frontier and hops < MAX_DEPTH:
        following: list[str] = []
        for node in frontier:
            for neighbour, kind in graph.get(node, ()):
                ways = parents.setdefault(neighbour, [])
                if (node, kind) in ways or len(ways) >= KEEP:
                    continue
                ways.append((node, kind))     # a new way to reach it: what it opens is looked at again
                following.append(neighbour)
        frontier, hops = following, hops + 1

    # The ways of being reached form a graph of their own, from the held accounts to the goal.
    # Walk it back from every destination: each combination of ways is a route.
    from_start: dict[str, list[list[tuple[str, str]]]] = {}

    def walked(node: str) -> list[list[tuple[str, str]]]:
        """Routes from a held account to this node, the shortest first (bounded: a dense graph has
        more combinations than anyone will read)."""
        if node in from_start:
            return from_start[node]
        from_start[node] = []  # written before recursing: a cycle ends here, it does not hang
        out: list[list[tuple[str, str]]] = []
        for previous, kind in parents[node]:
            if kind == "start":
                out.append([(node, kind)])
            else:
                out.extend(chain + [(node, kind)] for chain in walked(previous))
        # Every way in is looked at before the cut. The first way alone can fill it, with chains
        # that differ only in the groups they pass through and are one route when shown.
        out.sort(key=len)
        from_start[node] = _spread(out, CHAINS, lambda chain: _opening((kind, at) for at, kind in chain))
        return from_start[node]

    for end in parents:
        if end not in targets or end in starts:
            continue
        for chain in walked(end):
            if len(chain) <= MAX_DEPTH:
                keep(chain, end)
    cracking = {"kerberoast", "asrep", "acl_roast"}
    ordered = sorted(routes.values(), key=lambda p: (
        not p["automated"], p["length"], sum(1 for s in p["steps"] if s["type"] in cracking)))
    # The routes the harness can run whole, and -- whatever their length -- the first few leads:
    # a lead is often the only way in when no route can be run, and it must not be crowded out.
    run = [p for p in ordered if p["automated"]]
    leads = [p for p in ordered if not p["automated"]]

    def opening(route: dict) -> tuple[str, str]:
        return _opening((s["type"], s["sid"]) for s in route["steps"]) if route["length"] else ("", route["to_sid"])

    if leads:
        return _spread(run, MAX_PATHS - LEADS, opening) + _spread(leads, LEADS, opening)
    return _spread(run, MAX_PATHS, opening)


def _account(directory, sid: str) -> str:
    """The name a tool logs in with: the sAMAccountName, or the name without its domain."""
    item = directory.data["objects"].get(sid, {})
    return item.get("sam") or item.get("name", sid).split("@")[0]


def _domain(item: dict) -> str:
    """The domain an object belongs to, by its property or by the end of its name."""
    return (item.get("domain") or item.get("name", "").split("@")[-1].split(".", 1)[-1]).lower()


def _call(directory, kind: str, src: str, dst: str, held: dict, addresses: dict,
          policy: str = "") -> dict:
    """What takes the edge: the tool, the arguments the directory can fill in, what the caller
    still supplies, and what runs after it."""
    tool, fixed, supply, then, automated = TAKEN_BY[kind]
    target = directory.data["objects"].get(_real(dst), {})
    arguments: dict = dict(fixed)
    if tool == "recon_asrep":
        arguments["domain"] = target.get("domain", "")
    elif kind == "unconstrained":
        # No login of ours: the listener is given the account that delegates and its key, and the
        # domain controller to ask. The key is the credential (filled in below when it is held).
        arguments["account"] = _account(directory, _real(src))
        if address := addresses.get(_real(dst)):
            arguments["relay_target"] = address
    elif tool:  # everything else logs in somewhere, as the principal that holds the edge
        computer = _real(src if kind == "session" else dst)
        if tool in ("lsass", "secretsdump", "remote_exec") and (address := addresses.get(computer)):
            arguments["host"] = address
        actor = directory.data["objects"].get(computer, {})
        if actor.get("domain"):
            arguments["domain"] = actor["domain"]
        elif target.get("domain"):
            arguments["domain"] = target["domain"]
        if kind in ("acl_shadowcred", "acl_roast", "laps"):
            arguments["target"] = _account(directory, _real(dst))
        elif kind == "acl_addmember":
            # the tool adds `target` to `group` (it has no parameter for who holds the right)
            arguments["group"] = target.get("sam") or target.get("name", "")
            arguments["target"] = _account(directory, _real(src))
        elif kind in ("acl_grant", "acl_dcsync"):
            arguments["target"], arguments["principal"] = target.get("name", ""), _account(directory, _real(src))
        elif kind == "gpo":
            # the policy the step writes. A directory object for a policy is named by its display
            # name and domain ("SERVER HARDENING@CORP.LOCAL"), or by its GUID in braces: the tool
            # takes either, and resolves a display name itself.
            name = directory.data["objects"].get(policy, {}).get("name", "")
            if __import__("re").fullmatch(r"\{?[0-9a-fA-F-]{36}\}?", name):
                arguments["gpo_id"] = name
            elif name:
                arguments["gpo_name"] = name.split("@")[0]
        elif kind in ("rbcd", "allowed_to_act", "constrained"):
            arguments["delegate_to"] = _account(directory, _real(dst))
            if kind == "rbcd":
                # the account to be trusted: a machine account the depot holds a secret for, if any
                machine = next((s for s in held if directory.data["objects"].get(s, {}).get("t") == "computer"
                                and s != _real(dst)), None)
                if machine:
                    arguments["delegate_from"] = _account(directory, machine)
        arguments["username"] = _account(directory, _real(src))
    to_supply = [f"{name}: {TO_SUPPLY[name]}" for name in supply if name not in arguments]
    if src != "AUTH" and (loot := held.get(_real(src))):
        arguments["credential_id"] = loot[0]
        to_supply = [line for line in to_supply if not line.startswith("credential_id")]
    if src == "AUTH":
        # roasting needs any domain account: the first one the depot holds a secret for
        first = next(iter(held), "")
        arguments["username"] = _account(directory, first)
        if held.get(first):
            arguments["credential_id"] = held[first][0]
            to_supply = [line for line in to_supply if not line.startswith("credential_id")]
    return {"tool": tool, "arguments": arguments, "to_supply": to_supply, "then": list(then)}


def _render(directory, chain: list[tuple[str, str]], reached: str, held: dict, addresses: dict) -> dict:
    """A raw node/edge chain -> the step list shown to the operator. The synthetic nodes (AUTH,
    FULL:, membership) are folded away."""
    steps = []
    for number, (node, kind) in enumerate(chain):
        if kind in ("start", "already", "member"):
            continue
        if node == "AUTH":
            continue
        src_node = next((before for before, _ in reversed(chain[:number])
                         if before != "AUTH" and not before.startswith(FULL)), None)
        src = _label(directory, src_node) if src_node else "the foothold"
        dst = _label(directory, node)
        sentence, action, technique = EDGE[kind]
        said = {"src": src, "dst": dst}
        previous = chain[number - 1][0] if number else ""
        if kind == "gpo" and previous.startswith(FULL):   # the step names the policy and the computer both
            said["policy"] = _label(directory, previous)
        steps.append({
            "type": kind,
            "principal": dst,
            "sid": _real(node),
            "needs": sentence.format(**said),
            "action_class": action,
            "technique": technique,  # MITRE ATT&CK id, or "" where the step is not an attack technique
            "automated": TAKEN_BY.get(kind, ("", {}, (), (), False))[4] and action != "passive",
            "changes_directory": kind in WRITES,
            "left_open": kind in LEFT_OPEN,
            **(_call(directory, kind, src_node or "AUTH", node, held, addresses,
                     policy=previous[len(FULL):] if (kind == "gpo" and previous.startswith(FULL)) else "")
               if action != "passive" else {}),
            "missing": NOT_AUTOMATED.get(kind, ""),
        })
    start_sid = chain[0][0]
    acting = [s for s in steps if s["action_class"] != "passive"]
    return {
        "from": _label(directory, start_sid),
        "from_sid": start_sid,
        "to": _label(directory, reached),
        "to_sid": _real(reached),
        "length": len(acting),
        "steps": steps,
        "action_classes": sorted({s["action_class"] for s in steps}) or ["passive"],
        "automated": all(s["automated"] for s in acting),
    }


def _blind_spots(directory) -> list[str]:
    """What is missing from the collection and would change the answer if collected."""
    collected = directory.data["collected"].values()
    gaps = []
    if not any(c.get("admin") for c in collected):
        gaps.append("local-admin rights were not collected (SharpHound -c LocalAdmin): admin_to edges are missing")
    if not any(c.get("sessions") for c in collected):
        gaps.append("sessions were not collected (SharpHound -c Session): session edges are missing")
    if not any(directory.data.get("aces", {}).values()):
        gaps.append("the rights on objects were not collected (SharpHound -c ACL): every path over an ACL is missing")
    crackable, generated = _roastable(directory)
    if generated and not crackable:
        # a count and no name: what is said here is the harness's own text, shown unmarked
        gaps.append(
            f"kerberoast: the only accounts with a service principal name ({len(generated)}) are managed service "
            "or machine accounts, whose keys are random and do not crack offline: no roasting route is shown. "
            "Such an account is reached by reading its password (ReadGMSAPassword) or by a key credential")
    return gaps
