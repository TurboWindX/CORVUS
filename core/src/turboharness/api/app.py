"""Core HTTP app: GUI API, MCP endpoint (/mcp) and the static GUI."""

from __future__ import annotations

import asyncio
import itertools
import re
import secrets
import contextlib
import hmac
from typing import Annotated
from urllib.parse import urlsplit

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Path as PathParam, Request, Response
from fastapi.responses import StreamingResponse
from fastapi.concurrency import run_in_threadpool
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.datastructures import Headers
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import PlainTextResponse
from mcp.server.transport_security import TransportSecuritySettings

from .. import __version__, plugins as plugin_sdk
from ..assistant_gate import HostLLMError, HostLLMReset, check_operator_ports
from ..auth import AuthError
from ..autonomy import AutonomyError, MandateRequest
from ..depot import DepotError
from ..engagements import EngagementError
from ..exploration import ExplorationError, build_exploration_graph, record_exploration_note
from ..findings import FindingError
from ..gate_client import GateClientError
from ..intel import IntelError
from ..lab_ludus import LabError, LudusLab, lab_engagement_name
from ..mission import mission_report
from .lab_routes import build_lab_router
from ..murder import bind_crow, unbind_crow
from ..proposer import Proposer
from ..mcp_server import build_mcp
from ..models import Transport
from ..playbooks.acting_kerberoast import create_kerberoast
from ..playbooks.acting_spray import create_spray
from ..playbooks.acting_gpp import create_gpp
from ..playbooks.acting_spider import create_spider
from ..playbooks.acting_dcsync import create_dcsync
from ..playbooks.acting_adcs import create_adcs_esc, create_adcs_write
from ..playbooks.acting_ldap_enum import create_ldap_enum
from ..playbooks.acting_remote_exec import create_remote_exec
from ..playbooks.acting_delegation import create_delegation
from ..playbooks.acting_shadowcred import create_shadowcred
from ..playbooks.acting_dacl import create_dacl
from ..playbooks.acting_addcomputer import create_addcomputer
from ..playbooks.acting_adaccount import create_ad_account
from ..playbooks.acting_esc5 import create_esc5
from ..playbooks.acting_thirdparty import create_dns_records, create_gpo_abuse
from ..playbooks.acting_coerce import create_coerce
from ..playbooks.acting_certlogin import create_cert_auth
from ..playbooks.acting_mssql import create_mssql
from ..playbooks.acting_gettgt import create_gettgt
from ..playbooks.acting_nxc_reads import create_nxc_reads
from ..playbooks.acting_lsass import create_lsass
from ..playbooks.acting_dpapi import create_dpapi
from ..playbooks.acting_ticketer import create_ticketer
from ..playbooks.acting_trust_abuse import create_trust_abuse
from ..playbooks.acting_nopac import create_nopac
from ..playbooks.acting_zerologon import create_zerologon
from ..playbooks.acting_secretsdump import create_secretsdump
from ..playbooks.acting_crack import create_crack
from ..playbooks.acting_fileread import create_read_files
from ..playbooks.acting_snaffle import create_snaffle
from ..playbooks.acting_web import create_web  # noqa: F401 -- registers the web acting descriptor
from ..playbooks.acting_plugin import (
    approved_path as approved_plugins_path, create_plugin_plan, list_plugins as list_custom_plugins,
)
from ..playbooks.acting_pullfile import create_pullfile
from ..pivot_models import DEFAULT_PIVOT_PORT
from ..playbooks.acting_resolve import create_resolve
from ..playbooks import pivot_session, relay_session
from ..playbooks.engine import PlaybookError
from ..runner_client import Runner
from ..service import Harness
from ..settings import Settings
from ..tools.nmap import PortRange, Profile


# The GUI is a plain Vite/React build: its scripts and stylesheets are same-origin files, it
# talks only to /api on this origin, and its images are the files the build carries. Everything
# else is shut off, inline scripts and styles included: React writes its style props through
# CSSOM, which CSP does not treat as inline style, so no 'unsafe-inline' is needed.
CONTENT_SECURITY_POLICY = "; ".join(
    (
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self'",
        "font-src 'self'",
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
    )
)

SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    # frame-ancestors is the CSP answer; X-Frame-Options is for browsers that predate it.
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class OutputBody(BaseModel):
    text: str


class KillBody(BaseModel):
    engaged: bool


class PluginReviewBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement: str = Field(min_length=1, max_length=256)
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class PluginPlanBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plugin_id: str = Field(max_length=64)
    targets: list[str] = Field(max_length=64)
    arguments: dict[str, object] | None = None
    credential_id: str | None = Field(default=None, max_length=64)
    cleanup: bool = False


class PivotProposeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_addr: str
    cidrs: list[str] = Field(min_length=1, max_length=64)
    listen_port: int = Field(default=DEFAULT_PIVOT_PORT, ge=1, le=65535)  # one of the ports firewalls pass
    reconnect: bool = False
    route_context: str = Field(default="", max_length=4000)
    agent_path: str = Field(default="", max_length=300)
    # the ssh transport (`ssh_tun`): the tunnel is an SSH session the harness itself opens to the
    # jump host, with a login the depot holds. Nothing is put on the jump host.
    transport: str = Field(default="ligolo", pattern=r"^(ligolo|ssh)$")
    ssh_user: str = Field(default="", max_length=64)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    credential_id: str = Field(default="", max_length=64)
    via_pivot: str = Field(default="", max_length=64)  # a hop past the first: the pivot it rides


class PivotApproveBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_path: str | None = Field(default=None, max_length=300)
    # an ssh pivot: the SHA256 fingerprint of the jump host's key the operator confirmed
    host_key: str | None = Field(default=None, max_length=200)
    # a ligolo agent on a later hop: the certificate fingerprint it printed where it started
    agent_fingerprint: str | None = Field(default=None, max_length=128)


class PivotRejectBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="", max_length=400)


class SetupBody(BaseModel):
    setup_token: str
    passphrase: str


class LoginBody(BaseModel):
    passphrase: str


class LevelBody(BaseModel):
    level: int


class LootImportBody(BaseModel):
    text: str
    parser: str = "auto"
    filename: str = ""
    found_on: str = ""


class LootAddBody(BaseModel):
    kind: str
    value: str = ""
    account: str = ""
    realm: str = ""
    hash_type: str = ""
    label: str = ""
    found_on: str = ""
    note: str = ""


class LootUpdateBody(BaseModel):
    status: str | None = None
    note: str | None = None
    tags: list[str] | None = None
    works_on: dict | None = None


class LootIdsBody(BaseModel):
    ids: list[str]


class HashExportBody(BaseModel):
    include_machine: bool = False


class CrackedBody(BaseModel):
    text: str
    filename: str = ""


class WipeBody(BaseModel):
    passphrase: str


class FileQuotaBody(BaseModel):
    # the engagement's quota for sealed files, in GiB: an operator sets it; a file has no size of
    # its own. Strict: "20" in a string is not a number, and 2.5 is not a whole one.
    gb: int = Field(strict=True, ge=1, le=100_000)




def _download_name(name: str) -> str:
    """A file item's name as a download's filename: its base name (never a path, whichever way
    the slashes go), and none of its characters that a header could not carry."""
    base = re.split(r"[\\/]", name)[-1]
    return re.sub(r"[^A-Za-z0-9._ -]+", "_", base).strip(" .")[:120] or "file"


async def _read_bounded(request: Request, max_bytes: int) -> bytes:
    """Read a request body incrementally, failing with 413 as soon as it exceeds `max_bytes`."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > max_bytes:
                raise HTTPException(413, "file too large")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(413, "file too large")
        chunks.append(chunk)
    return b"".join(chunks)


class AssistantBody(BaseModel):
    text: str


class AssistantModelBody(BaseModel):
    provider: str = "anthropic"
    model: str = ""
    effort: str | None = None
    override: bool = False


class AssistantConfigBody(BaseModel):
    allow_third_party: bool | None = None
    provider: str | None = None
    base_url: str | None = None
    token: str | None = None
    clear_token: bool = False
    aws_region: str | None = None
    aws_access_key_id: str | None = None
    aws_secret_access_key: str | None = None
    activate: bool = False
    model: str | None = None
    override: bool = False


class AssistantTestBody(BaseModel):
    provider: str | None = None


class AssistantOAuthCodeBody(BaseModel):
    code: str


class AssistantThreadCreateBody(BaseModel):
    title: str = ""


class AssistantThreadUpdateBody(BaseModel):
    title: str | None = None
    pinned: bool | None = None


class MurderRoleBody(BaseModel):
    provider: str = "anthropic"
    model: str = ""
    limits: dict | None = None
    thinking: bool | None = None
    effort: str | None = None
    override: bool = False


class MurderStopBody(BaseModel):
    murder_id: str | None = None


class CrowLocalRejectBody(BaseModel):
    tool: str
    reason: str


class LocalLLMPullBody(BaseModel):
    model: str
    endpoint: str | None = None


class LocalLLMDeleteBody(BaseModel):
    model: str
    endpoint: str | None = None


class LocalLLMUseBody(BaseModel):
    model: str
    role: str
    endpoint: str | None = None


class LocalLLMKeepAliveBody(BaseModel):
    # seconds a model of the bundled engine stays loaded after its last use; None: the engine's own
    seconds: int | None = None


class HostLLMBody(BaseModel):
    allow: bool
    ports: list[int] = Field(default_factory=list, max_length=64)


class EngagementSaveBody(BaseModel):
    config: dict
    create: bool = False
    activate: bool = False


class IntelImportBody(BaseModel):
    content: str


class IntelTriageBody(BaseModel):
    match_id: str
    status: str
    note: str = ""


class BudgetBody(BaseModel):
    max_turns: int | None = None
    max_cost_usd: float | None = None
    max_tokens: int | None = None


class ExplorationNoteBody(BaseModel):
    asset: str = "engagement"
    kind: str = "hypothesis"
    status: str = "open"
    title: str
    reason: str = ""
    plan_id: str = ""


class EngagementImportBody(BaseModel):
    yaml: str
    activate: bool = True


class VpnDeleteBody(BaseModel):
    filename: str


class EngagementDeleteBody(BaseModel):
    delete_data: bool = False


class AutoBody(BaseModel):
    enabled: bool


class PlanBody(BaseModel):
    targets: list[str]
    profile: Profile = Profile.fast
    transport: Transport = Transport.execute
    ports: PortRange = PortRange.top


class CollectionBody(BaseModel):
    domain_controller_ip: str  # the DC's address: the policy target and the collector's nameserver
    domain: str
    username: str
    credential_id: str  # a depot item holding the password, NT hash or AES key
    methods: list[str] = []
    auth_method: str = "auto"
    dc_hostname: str | None = None
    global_catalog: str | None = None
    dns_tcp: bool = False
    use_ldaps: bool = False
    ldap_channel_binding: bool = False
    output_prefix: str | None = None


class EnumBody(BaseModel):
    domain_controller_ip: str  # the DC's address: the policy target (no credential, unauth)
    domain: str
    user_source: str = "rid_brute"  # rid_brute | users_ldap | kerberos (which candidate names exist)
    candidates: list[str] | None = None  # user_source kerberos: the names to ask the KDC about


class CertipyBody(BaseModel):
    dc_ip: str  # the DC's address: the policy target
    domain: str
    username: str
    credential_id: str  # a depot item holding the password, NT hash or AES key
    dc_only: bool = False
    use_ldaps: bool = True


class KerberoastBody(BaseModel):
    domain_controller_ip: str  # the DC's address: the policy target
    domain: str
    username: str
    credential_id: str  # a depot item holding the password, NT hash or AES key


class SprayBody(BaseModel):
    domain_controller_ip: str  # the DC's address: the policy target
    domain: str
    users: list[str]  # sAMAccountNames to spray the one candidate against
    credential_id: str  # a depot item holding the candidate password or NT hash
    protocol: str = "smb"  # smb | ldap


class GppBody(BaseModel):
    dc_ip: str  # the DC's address: the policy target
    domain: str
    username: str
    credential_id: str  # a depot item holding the password, NT hash or AES key
    modules: list[str] | None = None  # defaults to both: gpp_password, gpp_autologin


class SpiderBody(BaseModel):
    target: str  # the host whose shares are crawled: the policy target
    domain: str
    username: str
    credential_id: str  # a depot item holding the password, NT hash or AES key


class DcsyncBody(BaseModel):
    domain_controller_ip: str  # the DC's address: the policy target
    domain: str
    username: str
    credential_id: str  # a depot item holding the privileged login (password, NT hash or AES key)
    just_user: str | None = None  # scope the dump to one account (e.g. krbtgt)
    enabled_only: bool = False


class LdapEnumBody(BaseModel):
    dc_ip: str          # the DC's address: the policy target
    domain: str
    username: str
    credential_id: str  # a depot item holding the login (password, NT hash or AES key)
    module: str         # one of the fixed ldap_enum module allowlist
    target: str | None = None       # a subject sAMAccountName (daclread/groupmembership/shadow-creds/laps)
    principal: str | None = None    # daclread: a trustee SID to filter on
    rights: str | None = None       # daclread: an interesting right to filter on
    filter: str | None = None       # get-desc-users / user-desc: a grep-like token
    show_servers: bool = True       # subnets: include servers
    kdc_host: str | None = None


class RemoteExecBody(BaseModel):
    host: str           # the host to run on: the policy target
    domain: str | None = None
    username: str
    credential_id: str | None = None  # a depot login (password / NT hash / AES key)
    method: str         # psexec|smbexec|wmiexec|atexec|dcomexec|nxc_smb|nxc_wmi|nxc_winrm
    command: str        # the one command to run (a single argv element / stdin line)
    shell: str = "cmd"  # cmd | powershell (where the method supports it)
    local_auth: bool = False
    nxc_exec_method: str | None = None
    ticket_id: str | None = None  # a depot Kerberos ticket (pass-the-ticket), with dc_ip and hostname
    dc_ip: str | None = None
    hostname: str | None = None


class DelegationBody(BaseModel):
    operation: str      # enum | unconstrained | rbcd | rbcd_remove | addspn | dnstool | constrained | s4u2self
    dc_ip: str          # the DC/KDC: the policy target
    domain: str
    username: str
    credential_id: str
    target_user: str | None = None       # enum: restrict to one account
    include_disabled: bool = False
    delegate_from: str | None = None      # rbcd: the attacker account
    delegate_to: str | None = None        # rbcd: the victim object; addspn: the account
    keep: bool = False                    # writes: leave it in place (reverted by hand/operation)
    impersonate: str | None = None        # getST: the victim to mint a ticket as
    spn: str | None = None                # getST: target service; addspn: the SPN to add
    record_fqdn: str | None = None        # dnstool: the A record's owner
    record_ip: str | None = None          # dnstool: the address it points at
    altservice: str | None = None
    additional_ticket: str | None = None
    force_forwardable: bool = False
    use_ccache: bool = False


class AddComputerBody(BaseModel):
    dc_ip: str          # the DC: the policy target
    domain: str
    username: str
    credential_id: str
    operation: str = "add"               # add | delete
    computer_name: str | None = None     # add: optional; delete: required
    method: str = "SAMR"                 # SAMR | LDAPS


class CoercionBody(BaseModel):
    victim: str         # the host that is made to authenticate (the policy target)
    listener_ip: str    # where it is made to talk (in scope too)
    domain: str
    username: str
    credential_id: str
    method: str = "All"


class CertLoginBody(BaseModel):
    dc_ip: str                       # the DC: the policy target
    certificate_id: str              # a depot item of kind certificate
    domain: str | None = None
    username: str | None = None


class DnsRecordsBody(BaseModel):
    dc_ip: str                  # the domain controller: the policy target
    domain: str
    username: str
    credential_id: str          # a password or an NT hash
    zone: str | None = None
    forest: bool = False
    resolve: bool = False       # ask the DNS server for the records LDAP will not show
    srv: bool = False
    include_tombstoned: bool = False


class GpoAbuseBody(BaseModel):
    operation: str              # add | cleanup
    dc_ip: str                  # the domain controller (SYSVOL is written there): the policy target
    domain: str
    username: str               # a login that may edit the GPO
    credential_id: str          # a password or an NT hash
    gpo_id: str | None = None
    gpo_name: str | None = None
    scope: str = "computer"     # computer | user
    command: str | None = None  # add only, and required there: the tool's default is a public password
    taskname: str | None = None
    description: str = ""
    powershell: bool = False
    ldaps: bool = False


class Esc5Body(BaseModel):
    ca: str                   # the certificate authority's name
    ca_host: str              # where it runs: the policy target (a service is created there)
    dc_ip: str                # the domain controller's address
    domain: str
    username: str             # a login that is administrator on the CA host
    upn: str                  # the account the certificate is forged for (user@domain)
    credential_id: str
    template: str = "User"    # a certificate of the login's own is taken on it to forge from; "" for none
    timeout: int = 10


class AdAccountBody(BaseModel):
    action: str            # read | create | update
    dc_ip: str             # the domain controller: the policy target
    username: str          # the login's name
    domain: str
    user: str              # the account read, created (a computer's name, ending with $) or changed
    credential_id: str
    dns: str | None = None        # create: the new account's DNS name; update: "" deletes it
    spns: list[str] | None = None  # create: its SPNs; update: [] deletes every one
    sam: str | None = None        # update: the new sAMAccountName
    ldap_scheme: str = "ldaps"


class MssqlBody(BaseModel):
    operation: str       # logins | links | priv | privesc | rollback | enable_cmdshell |
                         # disable_cmdshell | exec | link_enable_cmdshell | link_disable_cmdshell |
                         # link_exec | coerce (listener_ip)
    host: str            # the SQL Server: the policy target
    username: str
    credential_id: str
    port: int = 1433
    domain: str | None = None
    local_auth: bool = False
    kdc_host: str | None = None
    linked_server: str | None = None
    command: str | None = None
    listener_ip: str | None = None   # coerce: where the server is made to authenticate (in scope)


class NxcReadsBody(BaseModel):
    host: str                   # the target's address: the policy target
    module: str                 # pre2k | webdav | timeroast
    domain: str | None = None
    username: str = ""          # empty with no credential_id: a null session
    credential_id: str | None = None
    local_auth: bool = False
    kdc_host: str | None = None
    all_computers: bool = False  # pre2k only
    reach_host: str | None = None  # reach only: the address the host is made to ping


class GetTgtBody(BaseModel):
    dc_ip: str               # the DC: the policy target
    domain: str
    username: str
    credential_id: str       # the account's password, NT hash or AES key


class ShadowCredBody(BaseModel):
    dc_ip: str          # the DC: the policy target
    domain: str
    username: str
    credential_id: str
    target: str         # the user/computer to add a KeyCredential on
    authenticate: bool = True


class DaclBody(BaseModel):
    operation: str      # grant_rights | grant_ownership | add_group_member | targeted_kerberoast
    dc_ip: str          # the DC: the policy target
    domain: str
    username: str
    credential_id: str
    target: str         # the object whose ACL/owner/membership/SPN is touched
    use_ldaps: bool = True
    principal: str | None = None      # the trustee to grant rights to / the new member
    right: str | None = None          # FullControl | ResetPassword | WriteMembers | DCSync
    rights_guid: str | None = None
    mask: str | None = None
    ace_type: str = "allowed"
    new_owner: str | None = None      # grant_ownership: the new owner principal
    group: str | None = None          # add_group_member / remove_group_member: the group
    changepw_protocol: str = "smb-samr"
    keep: bool = False                # leave grant_rights / grant_ownership / add_group_member in place
    original_owner: str | None = None  # restore_ownership: the prior owner's SID


class LsassBody(BaseModel):
    host: str           # the host whose LSASS is dumped: the policy target
    domain: str | None = None
    username: str
    credential_id: str  # depot login (privileged)
    method: str = "lsassy"   # lsassy | nanodump | procdump | handlekatz
    local_auth: bool = False


class SecretsDumpBody(BaseModel):
    host: str                   # the host whose SAM and LSA are dumped: the policy target
    domain: str | None = None
    username: str
    credential_id: str | None = None  # a depot login with administrator rights on the host (or ticket_id)
    backend: str = "nxc"        # nxc (NetExec --sam --lsa) | impacket (secretsdump.py)
    method: str = "regdump"     # nxc only: regdump | secdump
    local_auth: bool = False
    ticket_id: str | None = None  # a depot Kerberos ticket (pass-the-ticket), with the impacket backend
    dc_ip: str | None = None
    hostname: str | None = None


class ShareFileBody(BaseModel):
    share: str
    path: str                  # from the share's root


class ReadFilesBody(BaseModel):
    host: str                  # the host whose shares are read: the policy target
    username: str
    credential_id: str | None = None  # a depot login that can read the shares
    ticket_id: str | None = None      # or a depot Kerberos ticket, with dc_ip and hostname
    domain: str | None = None
    local_auth: bool = False
    files: list[ShareFileBody] | None = None  # left out: what the spider found on the host that is worth reading
    dc_ip: str | None = None
    hostname: str | None = None


class PullFileBody(BaseModel):
    hosts: list[str]              # the hosts whose shares the files come off (addresses): the policy targets
    files: list[str]              # each share<path>: the share's name (an export's path over NFS), the file's path under it
    username: str | None = None   # SMB: the account; NFS: none (AUTH_SYS asserts a uid)
    credential_id: str | None = None  # a depot login that can read the shares: a password, an NT hash or an AES key
    ticket_id: str | None = None      # or a depot Kerberos ticket, with domain_controller and hostnames
    domain: str | None = None
    protocol: str = "smb"
    nfs_uid: int = 0            # what AUTH_SYS asserts over NFS
    nfs_gid: int = 0
    nfs_gids: list[int] | None = None
    nfs_privport: bool = True   # a source port under 1024, as many servers require
    domain_controller: str | None = None
    hostnames: dict[str, str] | None = None
    timeout_s: int = Field(default=30, ge=5, le=600)   # the wait on one connection, in seconds


class SnaffleBody(BaseModel):
    hosts: list[str] = []         # the hosts whose shares are classified (addresses): the policy targets
    username: str | None = None   # SMB: the account; NFS: none (AUTH_SYS asserts a uid)
    credential_id: str | None = None  # a depot login that can read the shares: a password, an NT hash or an AES key
    ticket_id: str | None = None      # or a depot Kerberos ticket, with domain_controller and hostnames
    domain: str | None = None
    min_triage: str = "yellow"    # the lowest triage kept: black | red | yellow | green
    shares: list[str] | None = None  # left out: every share the hosts list; given: only these, by name
    dfs_paths: list[str] | None = None  # DFS namespace paths resolved to target shares on these hosts
    hosts_from_directory: bool = False  # also walk the file-server candidates the collected directory holds
    domain_controller: str | None = None  # the DC's address: an AES key or a ticket logs in with Kerberos
    hostnames: dict[str, str] | None = None  # address -> the host's DNS name, for a Kerberos login
    protocol: str = "smb"       # nfs: the exports are walked with CORVUS's own NFSv3 client, and no login
    nfs_uid: int = 0            # what AUTH_SYS asserts over NFS
    nfs_gid: int = 0
    nfs_gids: list[int] | None = None
    nfs_privport: bool = True   # a source port under 1024, as many servers require
    keep_files: bool = False    # keep the files a rule hit: at most keep_max_files, any size, sealed into the depot
    keep_max_files: int = 20
    user_names: list[str] | None = None       # account names looked for in files' text (Snaffler's -u)
    user_names_from_directory: bool = False   # or the ones Snaffler's tests pick from the collected directory
    dry_run: bool = False         # open no file: every file is judged by its name, extension and path
    file_list: bool = False       # a row for every share, folder and file the walk saw (names, sizes, times)
    timeout_s: int = Field(default=30, ge=5, le=600)   # the wait on one connection, in seconds
    rule_files: list[dict] | None = Field(default=None, max_length=40)   # the operator's own: [{name, text}]
    rule_mode: str = "add"        # add: laid over Snaffler's set; replace: these alone


class ResolveBody(BaseModel):
    domain_controller_ip: str       # the DC whose DNS is asked: the plan's policy target
    refresh: bool = False           # ask again for the computers that already have an address
    names: list[str] | None = None  # left out: every computer that has no address yet


class CrackBody(BaseModel):
    loot_ids: list[str] | None = None  # the hashes to crack; left out: every uncracked hash
    kinds: list[str] = []              # ...of these hash types (nt, krb5tgs_rc4, dcc2, ...)
    target: str | None = None          # where the hashes came from; taken from the first hash if left out
    wordlist: str = "rockyou.txt"      # a file in the runner's wordlist directory
    rules: str | None = None           # a rule set the runner carries (best64, dive, ...): that many times longer
    include_machine: bool = False      # machine-account hashes too (no wordlist holds them)
    limit: int = 2000                  # hashes per plan when the selection is "every uncracked hash"


class DpapiBody(BaseModel):
    host: str           # the host whose DPAPI store is dumped: the policy target
    domain: str | None = None
    username: str
    credential_id: str
    mode: str = "secrets"    # secrets (decrypt) | masterkey_hash (crackable)
    local_auth: bool = False
    cookies: bool = False    # secrets mode: also dump browser cookies
    nosystem: bool = False   # secrets mode: skip the SYSTEM (machine) DPAPI store


class TicketerBody(BaseModel):
    kind: str               # golden | silver | trust | diamond | sapphire
    domain: str
    domain_sid: str
    username: str           # principal to forge for
    credential_id: str | None = None  # golden/silver/trust: depot item holding the signing key
    key_ids: list[str] | None = None  # diamond/sapphire: signing key(s): NT hash and/or AES key
    login_id: str | None = None       # diamond/sapphire: depot item with the requester's login
    auth_user: str | None = None      # diamond/sapphire: the valid account requesting the real ticket
    impersonate: str | None = None    # sapphire: the powerful account whose PAC is used
    spn: str | None = None  # silver: the service; trust: krbtgt/<the other domain>
    extra_sid: str | None = None   # golden, trust: a SID of another domain in the PAC
    groups: list[str] | None = None  # golden, trust: groups by relative id
    user_id: int | None = None      # golden, trust, sapphire (PAC Requestor)
    dc_ip: str | None = None  # policy target (realm DC); -dc-ip for diamond/sapphire


class TrustAbuseBody(BaseModel):
    domain: str             # the child domain
    username: str           # a Domain Admin in the child domain
    credential_id: str      # depot item holding the child DA login
    target_rid: str = "500" # forest-root account to dump (500 = Administrator)
    dc_ip: str | None = None  # policy target


class NopacBody(BaseModel):
    domain: str
    username: str
    dc_ip: str              # the DC to check (must be IP)
    credential_id: str      # depot login (any domain user)


class ZerologonBody(BaseModel):
    host: str                       # the DC to probe (must be IP)
    username: str = ""              # optional low-priv login for the SMB layer (null session without)
    credential_id: str | None = None  # that login's password: a depot item, never a field on the plan
    domain: str = ""


class AdcsExploitBody(BaseModel):
    dc_ip: str                 # the DC/CA address: the policy target
    domain: str
    username: str
    credential_id: str         # a depot item holding the enrollment login
    ca: str                    # the CA name (from adcs_find)
    template: str              # the vulnerable template (from adcs_find)
    # ESC-scoped options (each drives a specific ESC; all optional)
    upn: str | None = None
    dns: str | None = None
    sid: str | None = None
    subject: str | None = None
    application_policies: list[str] = []
    key_size: int | None = None
    agent_template: str | None = None  # ESC3: the enrollment-agent template (step 1)
    on_behalf_of: str | None = None    # ESC3: DOMAIN\victim to enroll on behalf of (step 2)
    authenticate: bool = True  # chain certipy auth on the minted cert to recover the NT hash + TGT


class AdcsAdWriteBody(BaseModel):
    variant: str               # esc4 | esc7 | esc9 | esc10
    dc_ip: str                 # the DC/CA address: the policy target
    domain: str
    username: str              # the enrollment login (for esc9/esc10 this must be target_account)
    credential_id: str         # a depot item holding the login
    ca: str                    # the CA name (from adcs_find)
    # esc4 / esc7-enable mint target + SAN spoof
    template: str | None = None
    upn: str | None = None
    sid: str | None = None
    application_policies: list[str] = []
    # esc4: who -write-default-configuration grants ESC1 enroll rights to (default: certipy's S-1-5-11)
    esc1_target_sid: str | None = None
    # esc7: one right + the template it toggles (for enable_template)
    esc7_right: str | None = None     # enable_template | add_officer | add_manager
    esc7_template: str | None = None
    # esc9 / esc10: the controlled account whose UPN we swap, and the victim identity to inject
    target_account: str | None = None
    victim_upn: str | None = None


class RelayStartBody(BaseModel):
    relay_target: str = ""      # the host we relay TO: the policy target for the listener
                                # (empty for a Responder scenario, which relays to nothing)
    scenario: str              # one of the relay Scenario values
    listener_ip: str           # the interface the listener binds / the victim is coerced toward
    # Responder scenarios: the addresses/ranges watched or answered; poison only: names, wpad
    targets: list[str] = Field(default_factory=list)
    names: list[str] = Field(default_factory=list)
    wpad: bool = False
    # scenario-scoped options (validated against the scenario by RelayStartSpec)
    template: str | None = None
    escalate_user: str | None = None
    add_computer: str | None = None
    shadow_target: str | None = None
    command: str | None = None
    query: str | None = None
    # krbrelayx (unconstrained-delegation TGT capture): the delegating account, its depot key and
    # (for a password) its salt; timeout_s bounds the listener's life.
    account: str | None = None
    credential_id: str | None = None
    salt: str | None = None
    timeout_s: int | None = None
    # a relay behind a Perch: the active pivot, the jump-host address victims are coerced toward
    # (inside its CIDRs), and that listener's port
    pivot_id: str | None = None
    pivot_listen_addr: str | None = None
    pivot_listen_port: int | None = None
    mitm6_domains: list[str] | None = None   # mitm6: explicit domains it may answer (no wildcard)


class CoerceBody(BaseModel):
    victim: str                # the host to coerce into authenticating to the listener: the fire's target
    method: str = "All"        # a CoercionMethod value
    domain: str
    username: str
    credential_id: str         # the depot item used to reach the victim's RPC (revealed at fire time)


# What the MCP transport trusts when nothing else is said: the SDK's own defaults for a server bound
# to loopback (`mcp.server.lowlevel.server`), kept here so that adding a host does not drop them.
_MCP_LOOPBACK_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*")
_MCP_LOOPBACK_ORIGINS = ("http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*")
_LOOPBACK_NAMES = ("127.0.0.1", "localhost", "::1")
MCP_PATH = "/mcp"


def host_is_trusted(host: str, allowed_hosts: list[str]) -> bool:
    """Whether a host name, without its port, is one core was told to trust. The list is read as
    `TrustedHostMiddleware` reads it: a name, `*.domain` for every name under a domain (the
    domain itself is not one of them), or `*` for any."""
    host = host.strip().lower()
    if not host:
        return False
    for pattern in allowed_hosts:
        pattern = (pattern or "").strip().lower()
        if pattern and (host == pattern or (pattern.startswith("*") and host.endswith(pattern[1:]))):
            return True
    return False


def mcp_transport_security(allowed_hosts: list[str]) -> TransportSecuritySettings:
    """The Host check of the MCP endpoint, in step with the one the whole app has.

    A request's Host header is read twice. `TrustedHostMiddleware` answers `400 Invalid host
    header` to a host outside `TH_ALLOWED_HOSTS`, and the MCP transport has a check of its own
    against DNS rebinding, which answers `421` and knows loopback only unless told. The assistant
    reaches core on its address on the brain network, so with the second check left at its
    default its own MCP client could not connect: no AUGUR provider worked for either role, and
    the Antigravity route could not read its tools (found live on 2026-12-14). Both checks now
    read the same list: each host is trusted on any port, as the SDK writes its loopback ones.

    The SDK's check matches a host exactly or on any port, and nothing else: it has no way to
    say `*.corp.example`. So when the list holds a pattern its check is turned off, and the two
    things it did are done by others: the Host header is already held to the list by
    `TrustedHostMiddleware`, which reads patterns, on every request before it gets here, and the
    Origin header is held to it by `McpOriginCheck`."""
    hosts = [h.strip() for h in allowed_hosts if h and h.strip()]
    if any("*" in h for h in hosts):
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)

    def once(*groups) -> list[str]:
        out: list[str] = []
        for group in groups:
            for item in group:
                if item not in out:
                    out.append(item)
        return out

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=once(_MCP_LOOPBACK_HOSTS, [f"{h}:*" for h in hosts]),
        allowed_origins=once(_MCP_LOOPBACK_ORIGINS, [f"http://{h}:*" for h in hosts]),
    )


class McpOriginCheck:
    """Refuse a request to the MCP endpoint that a page of another site made.

    A browser says which site's page made a request in the Origin header; a client that is not
    a browser sends none, and a request without one is let by, as the SDK's own check does. An
    Origin is accepted when its host is loopback or one core was told to trust
    (`host_is_trusted`), over http or https and on any port; every other one, `null` included,
    is answered `403 Invalid Origin header`, the SDK's own answer.

    It runs for every request to the endpoint. While the list holds no pattern the SDK's check
    runs behind it and is the narrower of the two; with a pattern in the list this is the only
    check of the Origin (`mcp_transport_security`)."""

    def __init__(self, app, allowed_hosts: list[str]) -> None:
        self.app = app
        self.allowed_hosts = [h for h in allowed_hosts if h and h.strip()]

    def accepts(self, origin: str | None) -> bool:
        if not origin:
            return True
        try:
            parts = urlsplit(origin.strip())
            host = parts.hostname or ""
        except ValueError:
            return False
        if parts.scheme not in ("http", "https") or not host:
            return False
        return host in _LOOPBACK_NAMES or host_is_trusted(host, self.allowed_hosts)

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http":
            path = scope.get("path") or ""
            if path == MCP_PATH or path.startswith(MCP_PATH + "/"):
                origin = Headers(scope=scope).get("origin")
                if not self.accepts(origin):
                    reply = PlainTextResponse("Invalid Origin header", status_code=403)
                    await reply(scope, receive, send)
                    return
        await self.app(scope, receive, send)


ThreadId = Annotated[str, PathParam(pattern=r"^[A-Za-z0-9_-]{1,64}$")]


def create_app(settings: Settings | None = None, runner: Runner | None = None, gate=None,
               assistant_gate=None) -> FastAPI:
    settings = settings or Settings.from_env()
    harness = Harness(settings, runner=runner, gate=gate, assistant_gate=assistant_gate)

    brain_mcp_token = settings.mcp_token or secrets.token_urlsafe(32)

    async def assistant_call(method: str, path: str, *, timeout: float = 20.0, **kwargs) -> dict:
        if not settings.assistant_url:
            raise HTTPException(404, "this instance has no assistant container")
        if method.upper() == "POST" and path in ("/turn", "/side"):
            hdrs = dict(kwargs.pop("headers", None) or {})
            hdrs.setdefault("X-TH-MCP-Token", brain_mcp_token)
            kwargs["headers"] = hdrs
        try:
            async with httpx.AsyncClient(base_url=settings.assistant_url, timeout=timeout) as client:
                reply = await client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise HTTPException(502, f"assistant container unreachable: {exc}") from exc
        if reply.status_code >= 400:
            detail = (
                reply.json().get("detail")
                if reply.headers.get("content-type", "").startswith("application/json")
                else reply.text
            )
            raise HTTPException(reply.status_code, str(detail)[:500])
        return reply.json()

    mcp = build_mcp(harness, assistant_call=assistant_call if settings.assistant_url else None)
    mcp_app = mcp.streamable_http_app(transport_security=mcp_transport_security(settings.allowed_hosts))

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        info = await harness.runner.info()
        harness.evidence.append(
            "core_started",
            {"version": __version__, "runner": info.get("tools", {}), "reachable": info.get("reachable")},
        )
        async with mcp.session_manager.run():
            driver = asyncio.get_running_loop().create_task(proposer.run()) if proposer else None

            async def _pivot_lease_loop() -> None:
                while True:
                    await asyncio.sleep(20.0)
                    with contextlib.suppress(Exception):
                        await pivot_session.sync_and_renew(harness, renew=True)

            pivot_task = asyncio.get_running_loop().create_task(_pivot_lease_loop())
            try:
                lab_service.resume_snapshots()
                yield
            finally:
                await lab_service.stop_followers()
                pivot_task.cancel()
                if driver:
                    driver.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await pivot_task
                if driver:
                    with contextlib.suppress(asyncio.CancelledError):
                        await driver

    app = FastAPI(title="CORVUS", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.harness = harness

    def mcp_unauthorized() -> Response:
        return Response(
            '{"detail":"MCP bearer token required"}',
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
            media_type="application/json",
        )

    @app.middleware("http")
    async def mcp_context_and_guard(request: Request, call_next):
        # Fail closed for future read routes, including those which reconcile state.
        path = request.scope["path"]
        if request.method in ("GET", "HEAD") and path.startswith("/api/") and path not in ("/api/auth", "/api/health"):
            if not harness.auth.check(request.headers.get("x-operator-token", "")):
                return Response('{"detail":"operator login required"}', status_code=401, media_type="application/json")
        if path == MCP_PATH or path.startswith(MCP_PATH + "/"):
            auth = request.headers.get("authorization", "")
            supplied = (
                auth[7:].strip()
                if auth.lower().startswith("bearer ")
                else request.headers.get("x-mcp-token", "").strip()
            )
            if not supplied or not supplied.isascii():
                return mcp_unauthorized()
            lease = harness.crows.lookup(supplied)
            if lease is not None:
                harness.crows.seen(lease.crow_id)   # its seconds are counted from its first request
                tok = bind_crow(lease)
                try:
                    return await call_next(request)
                finally:
                    unbind_crow(tok)
            if not harness.mcp_client.matches(supplied) and not hmac.compare_digest(supplied, brain_mcp_token):
                return mcp_unauthorized()
        return await call_next(request)

    # Starlette wraps the middleware in reverse registration order. Reject foreign
    # hosts and origins before inspecting credentials or updating worker activity.
    app.add_middleware(McpOriginCheck, allowed_hosts=settings.allowed_hosts)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)

    # Added last, so it is the outermost middleware: even a response the guards above refuse
    # (an MCP 401, a rejected Host) leaves with the headers.
    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        if request.scope["path"].startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def operator(x_operator_token: str = Header(default="")) -> str:
        """Operator-only actions need a session from /api/login."""
        if not harness.auth.check(x_operator_token):
            raise HTTPException(401, "operator login required")
        return "operator"

    def plan_or_404(plan_id: str):
        plan = harness.store.plans.get(plan_id)
        if plan is None:
            raise HTTPException(404, "unknown plan")
        return plan

    @app.get("/api/health")
    async def health() -> dict:
        return {"ok": True, "version": __version__}

    @app.get("/api/auth")
    async def auth_state(x_operator_token: str = Header(default="")) -> dict:
        return {
            "setup_required": harness.auth.setup_required,
            "authenticated": harness.auth.check(x_operator_token),
        }

    @app.post("/api/setup")
    async def setup(body: SetupBody) -> dict:
        try:
            harness.auth.setup(body.setup_token, body.passphrase)
        except AuthError as exc:
            harness.evidence.append("auth_failed", {"what": "setup", "reason": str(exc)})
            raise HTTPException(exc.status, str(exc)) from exc
        harness.evidence.append("operator_setup", {})
        return {"ok": True}

    @app.post("/api/login")
    async def login(body: LoginBody) -> dict:
        try:
            token = harness.auth.login(body.passphrase)
        except AuthError as exc:
            harness.evidence.append("auth_failed", {"what": "login", "reason": str(exc)})
            raise HTTPException(exc.status, str(exc)) from exc
        harness.evidence.append("operator_login", {}, operator="operator")
        if proposer:
            proposer.operator_arrived()
        # the same passphrase unwraps the depot key; it stays in memory until the core stops
        harness.loot.unlock(body.passphrase)
        return {"token": token}

    @app.post("/api/logout")
    async def logout(x_operator_token: str = Header(default="")) -> dict:
        harness.auth.logout(x_operator_token)
        return {"ok": True}

    # The token of an MCP client of the operator's own (an editor, a second assistant). The brain
    # and the crows have theirs from core; this one is made here, by the operator, for a client
    # core does not start. Revoking this token never turns off authentication.

    def mcp_token_view() -> dict:
        return {**harness.mcp_client.status(), "required": True}

    @app.get("/api/mcp-token")
    async def mcp_token_state(who: str = Depends(operator)) -> dict:
        return mcp_token_view()

    @app.post("/api/mcp-token")
    async def mcp_token_issue(who: str = Depends(operator)) -> dict:
        """Make the token, replacing the one before it. The answer is the only place it is shown."""
        replaced = harness.mcp_client.status()["set"]
        try:
            token = harness.mcp_client.issue()
        except OSError as exc:
            raise HTTPException(500, f"the token could not be stored ({type(exc).__name__})") from exc
        harness.evidence.append("mcp_client_token_issued", {"replaced": replaced}, operator=who)
        return {**mcp_token_view(), "token": token}

    @app.post("/api/mcp-token/revoke")
    async def mcp_token_revoke(who: str = Depends(operator)) -> dict:
        try:
            had = harness.mcp_client.revoke()
        except OSError as exc:
            raise HTTPException(500, f"the token could not be removed ({type(exc).__name__})") from exc
        if had:
            harness.evidence.append("mcp_client_token_revoked", {}, operator=who)
        return mcp_token_view()

    @app.get("/api/engagement")
    async def engagement() -> dict:
        config = harness.config
        return {
            "name": config.engagement,
            "kind": config.kind.value,
            "authorization": config.authorization.model_dump(),
            "autonomy_level": harness.autonomy.level,
            "window": config.window.model_dump(mode="json"),
            "kill_switch": harness.store.kill_switch,
            "shutdown_errors": harness.store.shutdown_errors,
            "stopping": harness.stopping,
            "scope": {
                tier: getattr(config, tier).model_dump()
                for tier in ("in_scope", "auth_dependency", "third_party_infra", "excluded")
            },
            "playbooks": [
                {"id": p.id, "title": p.title, "description": p.description, "action_class": p.action_class.value}
                for p in harness.playbooks.playbooks.values()
            ],
        }

    async def _kick_gate() -> None:
        """Ask runner -> gate to refresh immediately after a scope or VPN change."""
        with contextlib.suppress(Exception):
            await harness.runner.info()

    @app.get("/api/engagements")
    async def list_engagements(name: str | None = None) -> dict:
        writable, reason = harness.manager.writable()
        try:
            detail = harness.manager.read_detail(name)
        except EngagementError as exc:
            raise HTTPException(404, str(exc)) from exc
        return {
            "active": harness.config.engagement,
            "multi": harness.manager.multi,
            "writable": writable,
            "locked_reason": reason,
            "engagements": harness.manager.list_all(),
            "detail": detail,
        }

    @app.post("/api/engagements")
    async def save_engagement(body: EngagementSaveBody, who: str = Depends(operator)) -> dict:
        try:
            cfg, _ = harness.manager.save_config(body.config, create=body.create, activate=body.activate)
            harness.evidence.append(
                "engagement_saved",
                {
                    "engagement": cfg.engagement,
                    "kind": cfg.kind.value,
                    "in_scope_cidrs": list(cfg.in_scope.cidrs),
                    "excluded_cidrs": list(cfg.excluded.cidrs),
                    "egress_adapter": cfg.egress.adapter,
                    "egress_hops": [h.name for h in cfg.egress.chain],
                    "activated": bool(body.activate),
                },
                operator=who,
            )
        except EngagementError as exc:
            raise HTTPException(400, str(exc)) from exc
        await _kick_gate()
        return await list_engagements(cfg.engagement)

    @app.post("/api/engagements/import")
    async def import_engagement(body: EngagementImportBody, who: str = Depends(operator)) -> dict:
        try:
            cfg, _ = harness.manager.import_yaml(body.yaml, activate=body.activate)
            harness.evidence.append(
                "engagement_imported",
                {"engagement": cfg.engagement, "kind": cfg.kind.value, "activated": bool(body.activate)},
                operator=who,
            )
        except EngagementError as exc:
            raise HTTPException(400, str(exc)) from exc
        await _kick_gate()
        return await list_engagements(cfg.engagement)

    @app.post("/api/engagements/{name}/select")
    async def select_engagement(name: str, who: str = Depends(operator)) -> dict:
        try:
            cfg, _ = harness.manager.select_active(name)
            harness.evidence.append("engagement_selected", {"engagement": cfg.engagement}, operator=who)
        except EngagementError as exc:
            raise HTTPException(400, str(exc)) from exc
        await _kick_gate()
        return await list_engagements(cfg.engagement)

    @app.post("/api/engagements/{name}/vpn")
    async def upload_vpn(
        name: str,
        request: Request,
        x_filename: str = Header(default="", alias="X-Filename"),
        who: str = Depends(operator),
    ) -> dict:
        raw = await _read_bounded(request, 256 * 1024)
        try:
            info = harness.manager.upload_vpn_file(name, x_filename, raw)
            harness.evidence.append(
                "vpn_file_uploaded",
                {"engagement": name, "path": info["path"], "size": info["size"]},
                operator=who,
            )
        except EngagementError as exc:
            raise HTTPException(400, str(exc)) from exc
        await _kick_gate()
        return {"uploaded": info, **(await list_engagements(name))}

    @app.post("/api/engagements/{name}/vpn/delete")
    async def delete_vpn(name: str, body: VpnDeleteBody, who: str = Depends(operator)) -> dict:
        try:
            harness.manager.delete_vpn_file(name, body.filename)
            harness.evidence.append(
                "vpn_file_deleted",
                {"engagement": name, "filename": body.filename},
                operator=who,
            )
        except EngagementError as exc:
            raise HTTPException(400, str(exc)) from exc
        await _kick_gate()
        return await list_engagements(name)

    @app.post("/api/engagements/{name}/reset")
    async def reset_engagement(name: str, who: str = Depends(operator)) -> dict:
        try:
            # Ensure no plan is running before archiving the active engagement's directory
            if name == harness.config.engagement:
                harness.ensure_idle()
            res = harness.manager.archive_reset(name)
            if name == harness.config.engagement:
                harness.rebind()
                harness.evidence.append(
                    "engagement_reset",
                    {"engagement": name, "archived_as": res["archived_as"]},
                    operator=who,
                )
        except EngagementError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"reset": res, **(await list_engagements(name))}

    @app.post("/api/engagements/{name}/delete")
    async def delete_engagement(name: str, body: EngagementDeleteBody, who: str = Depends(operator)) -> dict:
        try:
            res = harness.manager.delete_engagement(name, delete_data=body.delete_data)
            harness.evidence.append(
                "engagement_deleted",
                {
                    "engagement": res["deleted"],
                    "data_deleted": res["data_deleted"],
                    "switched_to": res["switched_to"],
                },
                operator=who,
            )
        except EngagementError as exc:
            raise HTTPException(400, str(exc)) from exc
        await _kick_gate()
        return {"deleted": res, **(await list_engagements())}

    @app.get("/api/graph")
    async def graph() -> dict:
        return harness.graph()

    @app.get("/api/hosts/{address}")
    async def host(address: str) -> dict:
        detail = harness.host_detail(address)
        if detail is None:
            raise HTTPException(404, "unknown host")
        return detail

    @app.get("/api/plans")
    async def plans() -> list[dict]:
        ordered = sorted(harness.store.plans.values(), key=lambda p: p.created, reverse=True)
        return [p.model_dump(mode="json") for p in ordered]

    @app.post("/api/plans")
    async def new_plan(body: PlanBody, who: str = Depends(operator)) -> dict:
        try:
            created = harness.playbooks.create_plan(
                "network_scan",
                body.targets,
                body.profile,
                body.transport,
                requested_by=who,
                port_range=body.ports,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/collections")
    async def new_collection(body: CollectionBody, who: str = Depends(operator)) -> dict:
        """Propose a SharpHound collection. It runs like a scan: approve it (or an autonomy
        mandate does), the runner collects through the egress lock, and the result is ingested
        into the directory layer automatically. The credential stays in the depot."""
        try:
            created = harness.playbooks.create_collection(
                domain_controller_ip=body.domain_controller_ip,
                domain=body.domain,
                username=body.username,
                credential_id=body.credential_id,
                methods=body.methods or None,
                auth_method=body.auth_method,
                dc_hostname=body.dc_hostname,
                global_catalog=body.global_catalog,
                dns_tcp=body.dns_tcp,
                use_ldaps=body.use_ldaps,
                ldap_channel_binding=body.ldap_channel_binding,
                output_prefix=body.output_prefix,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/enum")
    async def new_enum(body: EnumBody, who: str = Depends(operator)) -> dict:
        """Propose an unauthenticated enum + AS-REP roast. It runs like a scan: approve it (or
        an autonomy mandate does), the runner enumerates and roasts through the egress lock, and
        any crackable hash is stored in the depot. No credential is involved."""
        try:
            created = harness.playbooks.create_enum(
                domain_controller_ip=body.domain_controller_ip,
                domain=body.domain,
                user_source=body.user_source, candidates=body.candidates,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/certipy")
    async def new_certipy(body: CertipyBody, who: str = Depends(operator)) -> dict:
        """Propose ADCS vulnerability enumeration (certipy find -vulnerable). It runs like a scan:
        approve it (or an autonomy mandate does), the runner enumerates through the egress lock,
        and the vulnerable templates/CAs land on the plan. The credential stays in the depot."""
        try:
            created = harness.playbooks.create_certipy(
                dc_ip=body.dc_ip,
                domain=body.domain,
                username=body.username,
                credential_id=body.credential_id,
                dc_only=body.dc_only,
                use_ldaps=body.use_ldaps,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/kerberoast")
    async def new_kerberoast(body: KerberoastBody, who: str = Depends(operator)) -> dict:
        """Propose a Kerberoast (intrusive, authenticated). It runs like a scan: approve it (or an
        autonomy mandate covering the intrusive class does), the runner roasts every SPN through
        the egress lock, and the crackable $krb5tgs$ hashes are stored in the depot. The login
        credential stays in the depot and is revealed only at run time."""
        try:
            created = create_kerberoast(
                harness.playbooks,
                domain_controller_ip=body.domain_controller_ip,
                domain=body.domain,
                username=body.username,
                credential_id=body.credential_id,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/dcsync")
    async def new_dcsync(body: DcsyncBody, who: str = Depends(operator)) -> dict:
        """Propose a DCSync (intrusive, highest blast radius). It runs like a scan: approve it (or
        an intrusive-class mandate does), and the runner replicates the domain's account secrets
        from the DC. The NT hashes are stored in the depot and nowhere else on disk. The privileged
        login stays in the depot, revealed only at run time. just_user scopes the dump to one
        account."""
        try:
            created = create_dcsync(
                harness.playbooks,
                domain_controller_ip=body.domain_controller_ip,
                domain=body.domain,
                username=body.username,
                credential_id=body.credential_id,
                just_user=body.just_user,
                enabled_only=body.enabled_only,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/adcs_exploit")
    async def new_adcs_exploit(body: AdcsExploitBody, who: str = Depends(operator)) -> dict:
        """Propose ADCS exploitation (intrusive): mint a certificate off a vulnerable template/CA
        that adcs_find reported (ESC1/2/9/10/13/15 per the options) and, by default, authenticate
        with it to recover the target's NT hash + a TGT. Runs like a scan: approve it (or an
        intrusive-class mandate does). The minted cert and the NT hash go to the depot and nowhere
        else on disk; the enrollment login stays in the depot, revealed only at run time."""
        try:
            created = create_adcs_esc(
                harness.playbooks,
                dc_ip=body.dc_ip, domain=body.domain, username=body.username,
                credential_id=body.credential_id, ca=body.ca, template=body.template,
                upn=body.upn, dns=body.dns, sid=body.sid, subject=body.subject,
                application_policies=body.application_policies, key_size=body.key_size,
                agent_template=body.agent_template, on_behalf_of=body.on_behalf_of,
                authenticate=body.authenticate, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/adcs_adwrite")
    async def new_adcs_adwrite(body: AdcsAdWriteBody, who: str = Depends(operator)) -> dict:
        """Propose ADCS AD-write exploitation (intrusive): WRITE to the directory/CA to open an
        escalation window (ESC4 template overwrite, ESC7 CA control, ESC9/ESC10 account-UPN swap),
        mint a certificate through it, and RESTORE the change -- all in one runner job. Runs like a
        scan: approve it (or an intrusive-class mandate does). The directory is modified only for the
        enrollment, then auto-reverted; a failed revert is surfaced loudly with the exact manual
        command. The minted cert and NT hash go to the depot; the enrollment login stays in the depot,
        revealed only at run time."""
        try:
            created = create_adcs_write(
                harness.playbooks,
                variant=body.variant, dc_ip=body.dc_ip, domain=body.domain, username=body.username,
                credential_id=body.credential_id, ca=body.ca, template=body.template,
                upn=body.upn, sid=body.sid, application_policies=body.application_policies,
                esc1_target_sid=body.esc1_target_sid, esc7_right=body.esc7_right,
                esc7_template=body.esc7_template, target_account=body.target_account,
                victim_upn=body.victim_upn, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/ldap_enum")
    async def new_ldap_enum(body: LdapEnumBody, who: str = Depends(operator)) -> dict:
        """Propose LDAP recon (auth_traverse, read-only): run one NetExec ldap module against the DC
        to read a slice of the directory (DACLs, LAPS/gMSA, MAQ, subnets, groups, descriptions, key
        credentials). Runs like a scan: approve it (or an autonomy mandate does). Recovered LAPS
        passwords and descriptions go to the depot; the artifact holds metadata only. The login stays
        in the depot, revealed only at run time."""
        try:
            created = create_ldap_enum(
                harness.playbooks, dc_ip=body.dc_ip, domain=body.domain, username=body.username,
                credential_id=body.credential_id, module=body.module, target=body.target,
                principal=body.principal, rights=body.rights, filter=body.filter,
                show_servers=body.show_servers, kdc_host=body.kdc_host, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/remote_exec")
    async def new_remote_exec(body: RemoteExecBody, who: str = Depends(operator)) -> dict:
        """Propose a credentialed remote command (intrusive): run one command on a host over SMB/WMI/
        WinRM with recovered creds. Runs like a scan: approve it (or an intrusive-class mandate does).
        The command is a single argv element (or stdin line for smbexec), never a host-side shell
        string. Its stdout is recorded as the plan's artifact, not the evidence log; the login stays
        in the depot, revealed only at run time."""
        try:
            created = create_remote_exec(
                harness.playbooks, host=body.host, domain=body.domain, username=body.username,
                credential_id=body.credential_id, method=body.method, command=body.command,
                shell=body.shell, local_auth=body.local_auth, nxc_exec_method=body.nxc_exec_method,
                ticket_id=body.ticket_id, dc_ip=body.dc_ip, hostname=body.hostname, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/delegation")
    async def new_delegation(body: DelegationBody, who: str = Depends(operator)) -> dict:
        """Propose a Kerberos delegation operation: enumerate delegations (read), or abuse RBCD /
        constrained / S4U2self (intrusive). RBCD writes the victim's attribute then auto-reverts in the
        same run (a failed revert is surfaced loudly); with keep=true the write stays in place, to be
        closed by operation rbcd_remove. getST mints a service ticket kept in the depot.
        Runs like a scan: approve it (or a mandate of the matching class does). The login stays in the
        depot, revealed only at run time."""
        try:
            created = create_delegation(
                harness.playbooks, operation=body.operation, dc_ip=body.dc_ip, domain=body.domain,
                username=body.username, credential_id=body.credential_id, target_user=body.target_user,
                include_disabled=body.include_disabled, delegate_from=body.delegate_from,
                delegate_to=body.delegate_to, impersonate=body.impersonate, spn=body.spn,
                record_fqdn=body.record_fqdn, record_ip=body.record_ip,
                altservice=body.altservice, additional_ticket=body.additional_ticket,
                force_forwardable=body.force_forwardable, use_ccache=body.use_ccache,
                keep=body.keep, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/addcomputer")
    async def new_addcomputer(body: AddComputerBody, who: str = Depends(operator)) -> dict:
        """Propose a machine account change (intrusive): create a computer account of the domain --
        its generated password goes to the depot as that account's login -- or delete one. A directory
        write that stays until a delete plan takes it out; the plan says so. Runs like a scan: approve
        it (or a mandate of the matching class does). The creating login stays in the depot."""
        try:
            created = create_addcomputer(
                harness.playbooks, dc_ip=body.dc_ip, domain=body.domain, username=body.username,
                credential_id=body.credential_id, operation=body.operation,
                computer_name=body.computer_name, method=body.method, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/coerce")
    async def new_coerce(body: CoercionBody, who: str = Depends(operator)) -> dict:
        """Propose an authentication coercion (intrusive): make a host authenticate toward an address
        in scope with NetExec coerce_plus. The victim and the listener both have to be in scope. Runs
        like a scan: approve it (or a mandate of the matching class does). No secret is produced; the
        triggering login stays in the depot."""
        try:
            created = create_coerce(
                harness.playbooks, victim=body.victim, listener_ip=body.listener_ip, domain=body.domain,
                username=body.username, credential_id=body.credential_id, method=body.method,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/cert_auth")
    async def new_cert_auth(body: CertLoginBody, who: str = Depends(operator)) -> dict:
        """Propose a certificate login (pass-the-certificate): authenticate with a certificate the
        depot holds; the NT hash and ticket-granting ticket it gives go to the depot. Changes nothing
        anywhere. Runs like a scan: approve it (or a mandate covers the read). The certificate stays
        in the depot, revealed only at run time."""
        try:
            created = create_cert_auth(
                harness.playbooks, dc_ip=body.dc_ip, certificate_id=body.certificate_id,
                domain=body.domain, username=body.username, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/dns_records")
    async def new_dns_records(body: DnsRecordsBody, who: str = Depends(operator)) -> dict:
        """Propose a read of the domain's DNS records (adidnsdump): names and addresses, by any
        login, over LDAP on the domain controller. The records are on the plan. Approve it (or a
        mandate covers it)."""
        try:
            created = create_dns_records(harness.playbooks, dc_ip=body.dc_ip, domain=body.domain,
                                         username=body.username, credential_id=body.credential_id,
                                         zone=body.zone, forest=body.forest, resolve=body.resolve, srv=body.srv,
                                         include_tombstoned=body.include_tombstoned, requested_by=who)
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/gpo_abuse")
    async def new_gpo_abuse(body: GpoAbuseBody, who: str = Depends(operator)) -> dict:
        """Propose a GPO abuse (pyGPOAbuse): write an immediate scheduled task into a GPO the login
        may edit (the command is required), or remove it with operation cleanup. The write stays:
        the plan says so and carries the command that removes the task. Intrusive: it runs the
        command on every host the GPO reaches. Approve it (or a mandate covers it)."""
        try:
            created = create_gpo_abuse(harness.playbooks, operation=body.operation, dc_ip=body.dc_ip,
                                       domain=body.domain, username=body.username,
                                       credential_id=body.credential_id, gpo_id=body.gpo_id,
                                       gpo_name=body.gpo_name, scope=body.scope, command=body.command,
                                       taskname=body.taskname, description=body.description,
                                       powershell=body.powershell, ldaps=body.ldaps, requested_by=who)
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/esc5")
    async def new_esc5(body: Esc5Body, who: str = Depends(operator)) -> dict:
        """Propose ESC5, the golden certificate: back the certificate authority up from its host
        (a login that is administrator there; a service is created on the host for it), then forge
        a certificate for one account. Both certificates go to the depot, nothing of them to the
        log. Intrusive: code execution on the CA host. Approve it (or a mandate covers it)."""
        try:
            created = create_esc5(harness.playbooks, ca=body.ca, ca_host=body.ca_host, dc_ip=body.dc_ip,
                                  domain=body.domain, username=body.username, upn=body.upn,
                                  credential_id=body.credential_id, template=body.template,
                                  timeout=body.timeout, requested_by=who)
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/ad_account")
    async def new_ad_account(body: AdAccountBody, who: str = Depends(operator)) -> dict:
        """Propose an account edit over LDAP (certipy account): read an account's naming attributes
        (SPNs, DNS name, SID), create a computer account with a chosen DNS name and SPNs, or change
        the SPNs, the DNS name or the sAMAccountName of an account the login may write to. The
        domain controller is the policy target. The writes stay: the plan says so and carries the
        command that puts the account back. Runs like a scan: approve it (or a mandate covers it)."""
        try:
            created = create_ad_account(
                harness.playbooks, action=body.action, dc_ip=body.dc_ip, username=body.username,
                domain=body.domain, user=body.user, credential_id=body.credential_id, dns=body.dns,
                spns=body.spns, sam=body.sam, ldap_scheme=body.ldap_scheme, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/mssql")
    async def new_mssql(body: MssqlBody, who: str = Depends(operator)) -> dict:
        """Propose a SQL Server operation: a read (logins, links, priv), a write on the server
        (privesc, rollback, xp_cmdshell on or off, here or on a linked server), one command
        (exec, link_exec), or a coercion (coerce: the server's service account is made to
        authenticate toward listener_ip). The host is the policy target; a coercion's listener has
        to be in scope too. A command's output goes to the plan's artifact, not the log. Runs like
        a scan: approve it (or a mandate covers it)."""
        try:
            created = create_mssql(
                harness.playbooks, operation=body.operation, host=body.host, username=body.username,
                credential_id=body.credential_id, port=body.port, domain=body.domain,
                local_auth=body.local_auth, kdc_host=body.kdc_host, linked_server=body.linked_server,
                command=body.command, listener_ip=body.listener_ip, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/nxc_reads")
    async def new_nxc_reads(body: NxcReadsBody, who: str = Depends(operator)) -> dict:
        """Propose a read-only NetExec check (pre2k: pre-created computer accounts; webdav: whether
        WebClient runs; timeroast: SNTP-MS hashes; spooler: is the Print Spooler running; winlogon:
        the autologon values, a password among them; reach: can the host ping reach_host). What it
        recovers goes to the depot; the plan and the log carry names and counts only. Runs like a scan: approve it (or a
        mandate covers the read)."""
        try:
            created = create_nxc_reads(
                harness.playbooks, host=body.host, module=body.module, domain=body.domain,
                username=body.username, credential_id=body.credential_id, local_auth=body.local_auth,
                kdc_host=body.kdc_host, all_computers=body.all_computers,
                reach_host=body.reach_host, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/gettgt")
    async def new_gettgt(body: GetTgtBody, who: str = Depends(operator)) -> dict:
        """Propose a ticket request (over-pass-the-hash): with an account's hash, key or password in
        the depot, getTGT.py obtains a ticket-granting ticket, which goes to the depot. Changes
        nothing anywhere. Runs like a scan: approve it (or a mandate covers the read)."""
        try:
            created = create_gettgt(
                harness.playbooks, dc_ip=body.dc_ip, domain=body.domain, username=body.username,
                credential_id=body.credential_id, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/shadowcred")
    async def new_shadowcred(body: ShadowCredBody, who: str = Depends(operator)) -> dict:
        """Propose a shadow-credentials attack (intrusive): add a KeyCredential on a target you can
        write, authenticate with the resulting certificate to recover the target's NT hash + a TGT,
        then remove exactly the key added -- all in one run. Runs like a scan: approve it (or an
        intrusive-class mandate does). The PFX and NT hash go to the depot; a failed revert is surfaced
        loudly. The login stays in the depot, revealed only at run time."""
        try:
            created = create_shadowcred(
                harness.playbooks, dc_ip=body.dc_ip, domain=body.domain, username=body.username,
                credential_id=body.credential_id, target=body.target, authenticate=body.authenticate,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/dacl")
    async def new_dacl(body: DaclBody, who: str = Depends(operator)) -> dict:
        """Propose a DACL/ACL abuse (intrusive): grant rights, take ownership, add a group member, or
        targeted-kerberoast (write a temp SPN, roast, remove it). Runs like a scan: approve it (or an
        intrusive-class mandate does). The write auto-reverts in the same run; a failed revert is
        surfaced loudly. Roast hashes go to the depot; the login stays in the depot, revealed only at
        run time. force_change_password is not offered here (it needs more than one depot secret)."""
        try:
            created = create_dacl(
                harness.playbooks, operation=body.operation, dc_ip=body.dc_ip, domain=body.domain,
                username=body.username, credential_id=body.credential_id, target=body.target,
                use_ldaps=body.use_ldaps, principal=body.principal, right=body.right,
                rights_guid=body.rights_guid, mask=body.mask, ace_type=body.ace_type,
                new_owner=body.new_owner, group=body.group, changepw_protocol=body.changepw_protocol,
                keep=body.keep, original_owner=body.original_owner,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/lsass")
    async def new_lsass(body: LsassBody, who: str = Depends(operator)) -> dict:
        """Propose an LSASS credential dump (intrusive): with a privileged login, dump LSASS on a host
        and recover the logon credentials cached in memory. Runs like a scan: approve it (or an
        intrusive-class mandate does). Recovered hashes / plaintexts go to the depot; the login stays
        in the depot, revealed only at run time."""
        try:
            created = create_lsass(
                harness.playbooks, host=body.host, domain=body.domain, username=body.username,
                credential_id=body.credential_id, method=body.method, local_auth=body.local_auth,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/dpapi")
    async def new_dpapi(body: DpapiBody, who: str = Depends(operator)) -> dict:
        """Propose a DPAPI secret extraction (intrusive): with a privileged login, pull DPAPI-protected
        secrets (secrets mode) or crackable masterkey hashes (masterkey_hash mode) off a host. Runs
        like a scan: approve it (or an intrusive-class mandate does). Recovered secrets / hashes go to
        the depot; the login stays in the depot, revealed only at run time."""
        try:
            created = create_dpapi(
                harness.playbooks, host=body.host, domain=body.domain, username=body.username,
                credential_id=body.credential_id, mode=body.mode, local_auth=body.local_auth,
                cookies=body.cookies, nosystem=body.nosystem, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/ticketer")
    async def new_ticketer(body: TicketerBody, who: str = Depends(operator)) -> dict:
        """Propose a Kerberos ticket forge (golden/silver/trust/diamond/sapphire). Secrets are
        revealed at run time; the forged ccache goes to the depot. dc_ip is the policy target
        (scope + egress check it), and for diamond/sapphire the controller ticketer.py contacts.
        Intrusive; operator-initiated."""
        try:
            created = create_ticketer(
                harness.playbooks, kind=body.kind, domain=body.domain,
                domain_sid=body.domain_sid, username=body.username,
                credential_id=body.credential_id, key_ids=body.key_ids, login_id=body.login_id,
                auth_user=body.auth_user, impersonate=body.impersonate,
                spn=body.spn, extra_sid=body.extra_sid, groups=body.groups, user_id=body.user_id,
                dc_ip=body.dc_ip, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/trust_abuse")
    async def new_trust_abuse(body: TrustAbuseBody, who: str = Depends(operator)) -> dict:
        """Propose a child-to-forest trust escalation (raiseChild.py dump path). The child DA login
        is revealed at run time; dumped hashes go to the depot. Intrusive; operator-initiated."""
        try:
            created = create_trust_abuse(
                harness.playbooks, domain=body.domain, username=body.username,
                credential_id=body.credential_id, target_rid=body.target_rid,
                dc_ip=body.dc_ip, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/nopac")
    async def new_nopac(body: NopacBody, who: str = Depends(operator)) -> dict:
        """Propose a noPac vulnerability check (CVE-2021-42278/42287). Authenticated check; the login
        is revealed at run time. Result is metadata only (vulnerable yes/no). Intrusive."""
        try:
            created = create_nopac(
                harness.playbooks, domain=body.domain, username=body.username,
                dc_ip=body.dc_ip, credential_id=body.credential_id,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/zerologon")
    async def new_zerologon(body: ZerologonBody, who: str = Depends(operator)) -> dict:
        """Propose a Zerologon vulnerability check (CVE-2020-1472). Unauthenticated probe; detection
        only (the destructive exploit is refused). Result is metadata only. Intrusive."""
        try:
            created = create_zerologon(
                harness.playbooks, host=body.host, username=body.username,
                credential_id=body.credential_id, domain=body.domain,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/secretsdump")
    async def new_secretsdump(body: SecretsDumpBody, who: str = Depends(operator)) -> dict:
        """Propose a SAM/LSA dump (intrusive): with a login that is administrator on a host, read its
        local account hashes, its LSA secrets and its cached domain logons. Runs like a scan: approve
        it (or an intrusive-class mandate does). Everything the dump yields goes to the depot; the
        login stays in the depot, revealed only at run time. With backend=impacket the dump on a
        domain controller also covers NTDS.DIT."""
        try:
            created = create_secretsdump(
                harness.playbooks, host=body.host, username=body.username,
                credential_id=body.credential_id, domain=body.domain, local_auth=body.local_auth,
                backend=body.backend, method=body.method, ticket_id=body.ticket_id, dc_ip=body.dc_ip,
                hostname=body.hostname, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/crack")
    async def new_crack(body: CrackBody, who: str = Depends(operator)) -> dict:
        """Crack hashes the depot already holds with hashcat (intrusive: a credential attack). With
        no loot_ids it takes every hash that is not cracked yet. It sends nothing to any target and
        has no time limit: it ends when every hash is cracked or the wordlist runs out, or when the
        plan is stopped. Each password is stored in the depot as soon as it is found, so stopping
        loses nothing found by then. One crack plan runs at a time."""
        try:
            created = create_crack(
                harness.playbooks, loot_ids=body.loot_ids, kinds=body.kinds, target=body.target,
                wordlist=body.wordlist, rules=body.rules, include_machine=body.include_machine,
                limit=body.limit, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/directory/resolve")
    async def new_resolve(body: ResolveBody, who: str = Depends(operator)) -> dict:
        """Ask a domain controller's DNS for the collected computers' names (active_safe: a lookup
        against the DC, which is the only thing asked). What was collected is then compared with
        what was scanned: the computers never port-scanned come out as addresses to scan, and the
        ones outside the scope are listed."""
        try:
            created = create_resolve(
                harness.playbooks, body.domain_controller_ip, refresh=body.refresh, names=body.names,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/read_files")
    async def new_read_files(body: ReadFilesBody, who: str = Depends(operator)) -> dict:
        """Read the text files worth reading off a host's shares and store the credentials in them as
        untested passwords (auth_traverse: an authenticated read, nothing is changed). With no files
        it takes what spider found on that host."""
        try:
            created = create_read_files(
                harness.playbooks, body.host, body.username, body.credential_id, ticket_id=body.ticket_id,
                domain=body.domain, local_auth=body.local_auth,
                files=[file.model_dump() for file in body.files] if body.files else None,
                dc_ip=body.dc_ip, hostname=body.hostname, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.get("/api/cracking")
    async def cracking() -> dict:
        """For the Cracking tab: the crack plans, newest first, each with its progress while it
        runs, and what the depot holds to crack. Counts and account names only."""
        plans = sorted((p for p in harness.store.plans.values() if p.kind == "crack"),
                       key=lambda p: p.created, reverse=True)
        rows = []
        for plan in plans[:30]:
            row = plan.model_dump(mode="json")
            live = harness.playbooks.activity.get(plan.id) or {}
            row["progress"] = {"percent": live.get("percent"), "task": live.get("task")}
            rows.append(row)
        return {
            "plans": rows,
            "running": any(p.status.value in ("running", "approved") for p in plans),
            "to_crack": {
                row["type"]: {"hashes": row["total"], "cracked": row["cracked"], "left": row["to_crack"]}
                for row in (depot(harness.loot.summary).get("hashes") or [])
            },
        }

    @app.post("/api/snaffle")
    async def new_snaffle(body: SnaffleBody, who: str = Depends(operator)) -> dict:
        """Propose a run of Snaffler's classifiers over the shares of the hosts (auth_traverse,
        read-only). The hits' metadata lands on the plan; the text around each match goes to the
        depot, sealed. The login credential stays in the depot."""
        try:
            created = create_snaffle(
                harness.playbooks, body.hosts, body.username, body.credential_id,
                domain=body.domain, min_triage=body.min_triage, shares=body.shares,
                dfs_paths=body.dfs_paths, hosts_from_directory=body.hosts_from_directory,
                ticket_id=body.ticket_id, domain_controller=body.domain_controller, hostnames=body.hostnames,
                protocol=body.protocol, nfs_uid=body.nfs_uid, nfs_gid=body.nfs_gid, nfs_gids=body.nfs_gids,
                nfs_privport=body.nfs_privport, keep_files=body.keep_files, keep_max_files=body.keep_max_files,
                user_names=body.user_names, user_names_from_directory=body.user_names_from_directory,
                dry_run=body.dry_run, file_list=body.file_list, timeout_s=body.timeout_s,
                rule_files=body.rule_files, rule_mode=body.rule_mode, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/pullfile")
    async def new_pullfile(body: PullFileBody, who: str = Depends(operator)) -> dict:
        """Propose pulling the named files off the shares of the hosts (auth_traverse, read-only).
        The operator approves the exact paths; what is taken goes to the depot sealed, as a file
        of its own. The login credential stays in the depot."""
        try:
            created = create_pullfile(
                harness.playbooks, body.hosts, body.files, body.username, body.credential_id, body.ticket_id,
                body.domain, protocol=body.protocol, nfs_uid=body.nfs_uid, nfs_gid=body.nfs_gid,
                nfs_gids=body.nfs_gids, nfs_privport=body.nfs_privport, domain_controller=body.domain_controller,
                hostnames=body.hostnames, timeout_s=body.timeout_s, requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/spider")
    async def new_spider(body: SpiderBody, who: str = Depends(operator)) -> dict:
        """Propose a Snaffler-style SMB share crawl (auth_traverse, read-only). It runs like a
        scan: approve it (or an autonomy mandate does), the runner lists readable shares and
        classifies interesting files by severity. Nothing is downloaded; only file metadata is
        recorded on the plan. The login credential stays in the depot."""
        try:
            created = create_spider(
                harness.playbooks,
                target=body.target,
                domain=body.domain,
                username=body.username,
                credential_id=body.credential_id,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/gpp")
    async def new_gpp(body: GppBody, who: str = Depends(operator)) -> dict:
        """Propose a GPP credential hunt (auth_traverse, read-only). It runs like a scan: approve
        it (or an autonomy mandate does), the runner reads and decrypts GPP secrets from SYSVOL,
        and any credential found is stored in the depot. The login credential stays in the depot."""
        try:
            created = create_gpp(
                harness.playbooks,
                dc_ip=body.dc_ip,
                domain=body.domain,
                username=body.username,
                credential_id=body.credential_id,
                modules=body.modules,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/spray")
    async def new_spray(body: SprayBody, who: str = Depends(operator)) -> dict:
        """Propose a password spray (intrusive, guard-gated). It runs like a scan: approve it (or
        an intrusive-class mandate does), and the runner FIRST reads the lockout policy and refuses
        to spray unless one attempt per account is within budget. Accounts that authenticate are
        stored in the depot. The candidate credential stays in the depot, revealed only at run time."""
        try:
            created = create_spray(
                harness.playbooks,
                domain_controller_ip=body.domain_controller_ip,
                domain=body.domain,
                users=body.users,
                credential_id=body.credential_id,
                protocol=body.protocol,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.post("/api/relay")
    async def new_relay(body: RelayStartBody, who: str = Depends(operator)) -> dict:
        """Propose (and, under an intrusive-class mandate, bring up) a relay listener. Intrusive:
        scope + approval + the autonomy ceiling gate the relay target. The listener is a persistent
        process; it captures a victim's auth (coerced separately) and acts as the victim. No
        credential of ours is used — a relay steals the victim's."""
        options: dict = {}
        for name in ("template", "escalate_user", "add_computer",
                     "shadow_target", "command", "query", "targets", "names", "mitm6_domains"):
            value = getattr(body, name)
            if value:
                options[name] = value
        if body.wpad:
            options["wpad"] = True
        try:
            created = await relay_session.start_relay(
                harness.playbooks, harness.relays, relay_target=body.relay_target,
                scenario=body.scenario, listener_ip=body.listener_ip, requested_by=who,
                credential_id=body.credential_id, account=body.account, salt=body.salt,
                timeout_s=body.timeout_s, pivot_id=body.pivot_id,
                pivot_listen_addr=body.pivot_listen_addr, pivot_listen_port=body.pivot_listen_port,
                **options,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return created.model_dump(mode="json")

    @app.get("/api/relays")
    async def relays_list() -> dict:
        return {"sessions": [s.model_dump(mode="json") for s in harness.relays.list()]}

    @app.get("/api/pivots")
    async def pivots_list() -> dict:
        await pivot_session.sync_and_renew(harness, renew=False)
        return {"pivots": [pivot_session.session_view(s) for s in harness.pivots.list()]}

    @app.post("/api/pivots")
    async def pivot_propose_route(body: PivotProposeBody, who: str = Depends(operator)) -> dict:
        try:
            session = await pivot_session.propose_pivot(
                harness,
                agent_addr=body.agent_addr,
                cidrs=body.cidrs,
                listen_port=body.listen_port,
                reconnect=body.reconnect,
                route_context=body.route_context,
                agent_path=body.agent_path,
                transport=body.transport,
                ssh_user=body.ssh_user,
                ssh_port=body.ssh_port,
                credential_id=body.credential_id,
                via_pivot=body.via_pivot,
                requested_by=who,
            )
        except (PlaybookError, ValueError) as exc:
            raise HTTPException(422, str(exc).replace("Value error, ", "")) from exc
        return pivot_session.session_view(session)

    @app.post("/api/pivots/{pivot_id}/approve")
    async def pivot_approve_route(
        pivot_id: str,
        body: PivotApproveBody | None = None,
        who: str = Depends(operator),
    ) -> dict:
        try:
            session = await pivot_session.approve_pivot(
                harness,
                pivot_id,
                who,
                agent_path=body.agent_path if body else None,
                host_key=body.host_key if body else None,
                agent_fingerprint=body.agent_fingerprint if body else None,
            )
        except PlaybookError as exc:
            raise HTTPException(409, str(exc)) from exc
        return pivot_session.session_view(session)

    @app.post("/api/pivots/{pivot_id}/reject")
    async def pivot_reject_route(
        pivot_id: str,
        body: PivotRejectBody | None = None,
        who: str = Depends(operator),
    ) -> dict:
        try:
            session = pivot_session.reject_pivot(harness, pivot_id, who, reason=body.reason if body else "")
        except PlaybookError as exc:
            raise HTTPException(409, str(exc)) from exc
        return pivot_session.session_view(session)

    @app.post("/api/pivots/{pivot_id}/stop")
    async def pivot_stop_route(pivot_id: str, who: str = Depends(operator)) -> dict:
        try:
            session = await pivot_session.stop_pivot(harness, pivot_id, who)
        except PlaybookError as exc:
            raise HTTPException(409, str(exc)) from exc
        return pivot_session.session_view(session)

    @app.post("/api/pivots/{pivot_id}/agent-removed")
    async def pivot_agent_removed_route(pivot_id: str, who: str = Depends(operator)) -> dict:
        try:
            session = pivot_session.mark_agent_removed(harness, pivot_id, who)
        except PlaybookError as exc:
            raise HTTPException(404, str(exc)) from exc
        return pivot_session.session_view(session)

    @app.get("/api/relay/{session_id}")
    async def relay_get(session_id: str) -> dict:
        """One relay session as the runner reports it now (the listener asked each time: whether it
        is still up, and whether anything has landed). Metadata only, never a secret."""
        session = harness.relays.get(session_id)
        if session is None:
            raise HTTPException(404, "unknown relay session")
        await relay_session.refresh(harness.playbooks, harness.relays, session)
        return session.model_dump(mode="json")

    @app.post("/api/relay/{session_id}/approve")
    async def relay_approve(session_id: str, who: str = Depends(operator)) -> dict:
        """Bring a pending listener up by hand (the non-mandate path)."""
        try:
            session = await relay_session.approve_relay(harness.playbooks, harness.relays, session_id, who)
        except PlaybookError as exc:
            raise HTTPException(409, str(exc)) from exc
        return session.model_dump(mode="json")

    @app.post("/api/relay/{session_id}/coerce")
    async def relay_coerce(session_id: str, body: CoerceBody, who: str = Depends(operator)) -> dict:
        """Fire one coercion at a victim toward this session's listener. A SEPARATE intrusive act at
        a SEPARATE target: gated on the victim and re-checked against current scope at fire time, so
        a listener up for a while does not grandfather the victim. The triggering credential stays
        in the depot, revealed only at fire time."""
        try:
            session = await relay_session.coerce(
                harness.playbooks, harness.relays, session_id, victim=body.victim, method=body.method,
                domain=body.domain, username=body.username, credential_id=body.credential_id,
                requested_by=who,
            )
        except (PlaybookError, ValueError, DepotError) as exc:
            raise HTTPException(422, str(exc)) from exc
        return session.model_dump(mode="json")

    @app.post("/api/relay/{session_id}/stop")
    async def relay_stop(session_id: str, who: str = Depends(operator)) -> dict:
        """Tear the listener down and ingest its loot: secrets to the depot, AD writes recorded as
        revertable ChangeRecords, the loot dir shredded on the runner."""
        try:
            session = await relay_session.stop_relay(harness.playbooks, harness.relays, session_id, who)
        except PlaybookError as exc:
            raise HTTPException(404, str(exc)) from exc
        return session.model_dump(mode="json")

    @app.get("/api/plans/{plan_id}")
    async def plan(plan_id: str) -> dict:
        return plan_or_404(plan_id).model_dump(mode="json")

    @app.post("/api/plans/{plan_id}/approve")
    async def approve(plan_id: str, who: str = Depends(operator)) -> dict:
        plan_or_404(plan_id)
        try:
            return harness.playbooks.approve(plan_id, who).model_dump(mode="json")
        except PlaybookError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/api/plans/{plan_id}/cancel")
    async def cancel_plan(plan_id: str, who: str = Depends(operator)) -> dict:
        plan_or_404(plan_id)
        try:
            return (await harness.playbooks.cancel(plan_id, who)).model_dump(mode="json")
        except PlaybookError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/api/plans/{plan_id}/reject")
    async def reject(plan_id: str, who: str = Depends(operator)) -> dict:
        plan_or_404(plan_id)
        try:
            return harness.playbooks.reject(plan_id, who).model_dump(mode="json")
        except PlaybookError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/api/plans/{plan_id}/steps/{step_id}/output")
    async def output(plan_id: str, step_id: str, body: OutputBody, who: str = Depends(operator)) -> dict:
        plan_or_404(plan_id)
        try:
            result = await harness.playbooks.submit_output(plan_id, step_id, body.text, who)
        except PlaybookError as exc:
            raise HTTPException(409, str(exc)) from exc
        return result.model_dump(mode="json")

    @app.get("/api/coverage")
    async def coverage() -> dict:
        return harness.coverage()

    @app.get("/api/findings")
    async def findings() -> list[dict]:
        ordered = sorted(harness.store.findings.values(), key=lambda f: f.created, reverse=True)
        return [f.model_dump(mode="json") for f in ordered]

    @app.post("/api/findings/{finding_id}/{decision}")
    async def decide_finding(finding_id: str, decision: str, who: str = Depends(operator)) -> dict:
        if decision not in ("confirm", "dismiss"):
            raise HTTPException(404, "unknown action")
        try:
            return harness.findings.decide(finding_id, decision == "confirm", who).model_dump(mode="json")
        except FindingError as exc:
            raise HTTPException(404, str(exc)) from exc

    # -- loot depot: lists carry no secret values; values need the operator session --

    def depot(call):
        try:
            return call()
        except DepotError as exc:
            raise HTTPException(exc.status, str(exc)) from exc

    @app.get("/api/loot")
    async def loot(kind: str = "", q: str = "", host: str = "", offset: int = 0, limit: int = 200) -> dict:
        return harness.loot.listing(kind, q, host, offset, limit)

    @app.post("/api/loot")
    async def loot_add(body: LootAddBody, who: str = Depends(operator)) -> dict:
        return depot(lambda: harness.loot.add_manual(**body.model_dump(), operator=who))

    @app.post("/api/loot/import")
    async def loot_import(body: LootImportBody, who: str = Depends(operator)) -> dict:
        return depot(lambda: harness.loot.import_text(body.parser, body.text, body.filename, body.found_on, who))

    @app.post("/api/loot/reveal")
    async def loot_reveal(body: LootIdsBody, who: str = Depends(operator)) -> list[dict]:
        return depot(lambda: harness.loot.reveal(body.ids, who))

    @app.post("/api/loot/hashes/export")
    async def loot_export(body: HashExportBody, who: str = Depends(operator)) -> Response:
        archive, _ = depot(lambda: harness.loot.export_hashes(who, body.include_machine))
        name = f"hashes-{harness.config.engagement}.zip"
        return Response(
            archive,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"},
        )

    @app.post("/api/loot/hashes/cracked")
    async def loot_cracked(body: CrackedBody, who: str = Depends(operator)) -> dict:
        return depot(lambda: harness.loot.import_cracked(body.text, body.filename, who))

    @app.post("/api/loot/wipe")
    async def loot_wipe(body: WipeBody, who: str = Depends(operator)) -> dict:
        try:
            harness.auth.verify(body.passphrase)
        except AuthError as exc:
            raise HTTPException(exc.status, str(exc)) from exc
        harness.loot.wipe(who)
        harness.loot.unlock(body.passphrase)
        return harness.loot.summary()

    # -- files in the depot: too large to be a value, sealed beside it (turboharness.lootfiles) --

    @app.get("/api/loot/files/quota")
    async def loot_file_quota() -> dict:
        return harness.loot.file_usage()

    @app.post("/api/loot/files/quota")
    async def loot_file_quota_set(body: FileQuotaBody, who: str = Depends(operator)) -> dict:
        return depot(lambda: harness.loot.set_file_quota_gb(body.gb, who))

    @app.get("/api/loot/{loot_id}/file")
    async def loot_file(loot_id: str, who: str = Depends(operator)) -> StreamingResponse:
        """A file item's content, as a download for the operator. The whole sealed file is checked
        against the item before the first byte is sent (a damaged seal is an error here, never a
        short download), and the read is recorded without the content."""
        try:
            chunks = depot(lambda: harness.loot.open_file(loot_id, who))
            first = await asyncio.to_thread(next, chunks, None)  # here, before the response starts
        except DepotError as exc:
            raise HTTPException(exc.status, str(exc)) from exc
        item = harness.loot.items.get(loot_id)
        kept = item.file if item is not None else None
        if kept is None:
            chunks.close()
            raise HTTPException(404, f"unknown loot item: {loot_id}")
        return StreamingResponse(
            itertools.chain(() if first is None else (first,), chunks),
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{_download_name(kept.name)}"',
                "Content-Length": str(kept.size),
                "X-TH-Sha256": kept.sha256,
                "X-TH-Name": _download_name(kept.name),
                "Cache-Control": "no-store",
            },
        )

    @app.post("/api/loot/{loot_id}/update")
    async def loot_update(loot_id: str, body: LootUpdateBody, who: str = Depends(operator)) -> dict:
        return depot(lambda: harness.loot.update(loot_id, who, **body.model_dump()))

    @app.post("/api/loot/{loot_id}/delete")
    async def loot_delete(loot_id: str, who: str = Depends(operator)) -> dict:
        depot(lambda: harness.loot.delete(loot_id, who))
        return {"ok": True}

    # -- directory data (SharpHound collection): feeding it is an operator action --

    @app.get("/api/directory")
    async def directory() -> dict:
        return harness.directory_summary()

    @app.get("/api/paths")
    async def paths(goal: str = "") -> dict:
        """Read-only routes from a held credential to domain admin, from the stored data."""
        return harness.escalation_paths(goal.strip() or None)

    @app.post("/api/directory/import")
    async def directory_import(request: Request, x_filename: str = Header(default=""), who: str = Depends(operator)) -> dict:
        """Body: the zip SharpHound wrote (or one of its JSON files), as raw bytes."""
        from ..directory import MAX_ARCHIVE, DirectoryError

        raw = await _read_bounded(request, MAX_ARCHIVE)
        try:
            return await run_in_threadpool(harness.directory.import_archive, raw, x_filename, who)
        except DirectoryError as exc:
            raise HTTPException(exc.status, str(exc)) from exc

    @app.get("/api/directory/object")
    async def directory_object(name: str) -> dict:
        sid = harness.directory.find(name)
        if sid is None:
            raise HTTPException(404, "not in the directory data (give the name as USER@DOMAIN, HOST.DOMAIN or a SID)")
        return harness.directory.principal_view(sid)

    @app.get("/api/autonomy")
    async def autonomy() -> dict:
        return harness.autonomy.status()

    @app.post("/api/autonomy/level")
    async def set_level(body: LevelBody, who: str = Depends(operator)) -> dict:
        try:
            harness.autonomy.set_level(body.level, who)
        except AutonomyError as exc:
            raise HTTPException(409, str(exc)) from exc
        return harness.autonomy.status()

    @app.post("/api/mandates")
    async def new_mandate(body: MandateRequest, who: str = Depends(operator)) -> dict:
        try:
            return harness.autonomy.view(harness.autonomy.create(body, who))
        except AutonomyError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/api/mandates/unattended")
    async def new_unattended_mandate(who: str = Depends(operator)) -> dict:
        """Authorize an unattended run in one step: a mandate built from scope, not hand-typed. It
        covers every in-scope target and every playbook up to the current level's ceiling, at the
        standard pace. It has NO plan cap and NO expiry: it ends only when the operator stops it
        (the kill switch, or revoking it). Destructive actions are never covered, and on a client
        engagement the engagement file must record the rules-of-engagement reference."""
        try:
            return harness.autonomy.view(harness.autonomy.create_unattended(who))
        except AutonomyError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/api/mandates/{mandate_id}/revoke")
    async def revoke_mandate(mandate_id: str, who: str = Depends(operator)) -> dict:
        try:
            return harness.autonomy.view(harness.autonomy.revoke(mandate_id, who))
        except AutonomyError as exc:
            raise HTTPException(404, str(exc)) from exc

    # -- chat panel: the operator talks to the assistant (Claude Code in its own container) --

    proposer = Proposer(harness, assistant_call) if settings.assistant_url else None
    if proposer:
        harness.on_rebind = proposer.rebind
    app.state.proposer = proposer

    @app.get("/api/budget")
    async def get_budget() -> dict:
        original = harness.store
        live_usage = None
        if settings.assistant_url:
            with contextlib.suppress(HTTPException):
                st = await assistant_call("GET", "/state", params={"after": 10**9})
                live_usage = st.get("usage")
            with contextlib.suppress(HTTPException):
                murder_state = await assistant_call("GET", "/murder")
                harness.record_murder_views(murder_state)
        return harness.autonomy.budget_status(live_usage if harness.store is original else None)

    @app.post("/api/budget")
    def set_budget(body: BudgetBody, who: str = Depends(operator)) -> dict:
        try:
            return harness.autonomy.set_budget(
                max_turns=body.max_turns,
                max_cost_usd=body.max_cost_usd,
                max_tokens=body.max_tokens,
                operator=who,
            )
        except AutonomyError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/budget/reset")
    async def reset_budget_usage(who: str = Depends(operator)) -> dict:
        if settings.assistant_url:
            with contextlib.suppress(HTTPException):
                await assistant_call("POST", "/usage/reset")
        return harness.autonomy.reset_usage(who)

    @app.get("/api/assistant")
    async def assistant_state(after: int = 0) -> dict:
        if not settings.assistant_url:
            return {"configured": False}
        try:
            state = await assistant_call("GET", "/state", params={"after": after})
            budget = harness.autonomy.budget_status(state.get("usage"))
            return {"configured": True, "reachable": True, **state, **proposer.state(), "budget": budget}
        except HTTPException as exc:
            return {
                "configured": True,
                "reachable": False,
                "problem": str(exc.detail),
                "events": [],
                "busy": False,
                **proposer.state(),
                "budget": harness.autonomy.budget_status(),
            }

    @app.post("/api/assistant/auto")
    async def assistant_auto(body: AutoBody, who: str = Depends(operator)) -> dict:
        if not proposer:
            raise HTTPException(404, "this instance has no assistant container")
        proposer.set_enabled(body.enabled)
        proposer.operator_arrived()
        harness.evidence.append("assistant_auto_propose", {"enabled": body.enabled}, operator=who)
        return proposer.state()

    @app.get("/api/mission")
    async def mission() -> dict:
        network = await harness.network()
        assistant = {"configured": bool(settings.assistant_url)}
        if settings.assistant_url:
            with contextlib.suppress(HTTPException):
                assistant.update(await assistant_call("GET", "/state", params={"after": 10**9}))
        info = harness._graph().get("directory", {}) if harness.directory.loaded else {}
        return mission_report(
            coverage=harness.coverage(),
            plans=list(harness.store.plans.values()),
            findings=list(harness.store.findings.values()),
            directory_loaded=harness.directory.loaded,
            directory_matched=int(info.get("matched_hosts", 0) or 0),
            in_scope=list(harness.config.in_scope.cidrs),
            egress=network["egress"],
            assistant=assistant,
            kill_switch=harness.store.kill_switch,
            kind=harness.config.kind.value,
            authorization=harness.config.authorization.model_dump(),
            objective=harness.objective(),
            harness_issues=len(harness.evidence.open_harness_issues()),
        )

    @app.get("/api/objective")
    async def objective() -> dict:
        """The objective as the harness counts it: domain admin reached or not, per collected
        domain, and by what (a finished dcsync plan, or a held account local administrator on a
        domain controller). Read-only; names and plan ids only."""
        return harness.objective()

    @app.post("/api/assistant/turn")
    async def assistant_turn(body: AssistantBody, who: str = Depends(operator)) -> dict:
        text = body.text.strip()
        if not text:
            raise HTTPException(400, "empty message")
        if harness.store.kill_switch:
            raise HTTPException(409, "kill switch engaged: release it before talking to the assistant")
        if proposer:
            proposer.resume_from_operator()
        result = await assistant_call("POST", "/turn", json={"text": text})
        harness.evidence.append("assistant_prompt", {"text": text[:4000], "length": len(text)}, operator=who)
        return result

    @app.post("/api/assistant/stop")
    async def assistant_stop(who: str = Depends(operator)) -> dict:
        if proposer:
            proposer.pause_on_stop()
        result = await assistant_call("POST", "/stop")
        harness.evidence.append("assistant_stopped", {}, operator=who)
        return result

    @app.post("/api/assistant/reset")
    async def assistant_reset(who: str = Depends(operator)) -> dict:
        result = await assistant_call("POST", "/reset")
        proposer.conversation_reset()
        harness.evidence.append("assistant_new_conversation", {}, operator=who)
        return result

    @app.get("/api/assistant/threads")
    async def assistant_threads() -> dict:
        return await assistant_call("GET", "/threads")

    @app.post("/api/assistant/threads")
    async def assistant_thread_create(body: AssistantThreadCreateBody, who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", "/threads", json={"title": body.title})
        if proposer:
            proposer.conversation_reset()
        harness.evidence.append("assistant_thread_created", {"active": res.get("active")}, operator=who)
        return res

    @app.get("/api/assistant/threads/{thread_id}/events")
    async def assistant_thread_events(thread_id: ThreadId) -> dict:
        return await assistant_call("GET", f"/threads/{thread_id}/events")

    @app.post("/api/assistant/threads/{thread_id}/select")
    async def assistant_thread_select(thread_id: ThreadId, who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", f"/threads/{thread_id}/select")
        harness.evidence.append("assistant_thread_selected", {"active": res.get("active")}, operator=who)
        return res

    @app.post("/api/assistant/threads/{thread_id}")
    async def assistant_thread_update(
        thread_id: ThreadId, body: AssistantThreadUpdateBody, who: str = Depends(operator)
    ) -> dict:
        return await assistant_call("POST", f"/threads/{thread_id}", json=body.model_dump())

    @app.post("/api/assistant/threads/{thread_id}/delete")
    async def assistant_thread_delete(thread_id: ThreadId, who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", f"/threads/{thread_id}/delete")
        harness.evidence.append("assistant_thread_deleted", {"deleted": thread_id, "active": res.get("active")}, operator=who)
        return res

    @app.post("/api/assistant/side")
    async def assistant_side(body: AssistantBody, who: str = Depends(operator)) -> dict:
        text = body.text.strip()
        if not text:
            raise HTTPException(400, "empty question")
        if harness.store.kill_switch:
            raise HTTPException(409, "kill switch engaged: release it before talking to the assistant")
        res = await assistant_call("POST", "/side", json={"text": text}, timeout=100.0)
        harness.evidence.append(
            "assistant_side_question",
            {"length": len(text), "ok": bool(res.get("ok")), "tools": res.get("tools") or []},
            operator=who,
        )
        return res

    @app.get("/api/assistant/model")
    async def assistant_model() -> dict:
        return await assistant_call("GET", "/model")

    @app.post("/api/assistant/model")
    async def assistant_set_model(body: AssistantModelBody, who: str = Depends(operator)) -> dict:
        payload: dict = {"provider": body.provider, "model": body.model, "override": body.override}
        if body.effort is not None:
            payload["effort"] = body.effort
        result = await assistant_call("POST", "/model", json=payload)
        active_entry = next((p for p in result.get("catalog", []) if p.get("name") == result.get("provider")), None)
        harness.evidence.append(
            "assistant_model_changed",
            {
                "provider": result.get("provider"),
                "model": result.get("model"),
                "effort": result.get("effort"),
                "third_party": bool(active_entry.get("third_party")) if active_entry else result.get("provider") not in ("", "anthropic"),
                "model_verified": bool(result.get("model_verified")),
            },
            operator=who,
        )
        return result

    @app.get("/api/assistant/models")
    async def assistant_models(provider: str = "", refresh: bool = False, who: str = Depends(operator)) -> dict:
        """The models a provider offers. Operator only: a refresh asks the provider's endpoint."""
        return await assistant_call(
            "GET", "/models", params={"provider": provider[:40], "refresh": "true" if refresh else "false"})

    @app.post("/api/assistant/config")
    async def assistant_config(body: AssistantConfigBody, who: str = Depends(operator)) -> dict:
        result = await assistant_call("POST", "/config", json=body.model_dump())
        # Evidence log records metadata only: never any API key, token, or AWS secret.
        harness.evidence.append(
            "assistant_config_changed",
            {
                "allow_third_party": result.get("third_party_allowed"),
                "configured_provider": body.provider,
                "active_provider": result.get("provider"),
                "active_model": result.get("model"),
                "base_url": body.base_url if body.base_url is not None else None,
                "token_updated": bool(body.token) or bool(body.aws_secret_access_key),
                "token_cleared": bool(body.clear_token),
                "activated": bool(body.activate),
                "model_verified": bool(result.get("model_verified")),
            },
            operator=who,
        )
        return result

    @app.post("/api/assistant/test")
    async def assistant_test(body: AssistantTestBody, who: str = Depends(operator)) -> dict:
        return await assistant_call("POST", "/test", json={"provider": body.provider})

    @app.get("/api/assistant/oauth/status")
    async def assistant_oauth_status(who: str = Depends(operator)) -> dict:
        return await assistant_call("GET", "/oauth/status")

    @app.post("/api/assistant/oauth/start")
    async def assistant_oauth_start(who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", "/oauth/start", timeout=30.0)
        harness.evidence.append("assistant_oauth_started", {"state": res.get("state")}, operator=who)
        return res

    @app.post("/api/assistant/oauth/code")
    async def assistant_oauth_code(body: AssistantOAuthCodeBody, who: str = Depends(operator)) -> dict:
        # Never log the authorization code.
        res = await assistant_call("POST", "/oauth/code", json={"code": body.code}, timeout=30.0)
        harness.evidence.append(
            "assistant_oauth_completed",
            {"state": res.get("state"), "signed_in": bool(res.get("signed_in"))},
            operator=who,
        )
        return res

    @app.post("/api/assistant/oauth/cancel")
    async def assistant_oauth_cancel(who: str = Depends(operator)) -> dict:
        return await assistant_call("POST", "/oauth/cancel")

    @app.post("/api/assistant/oauth/logout")
    async def assistant_oauth_logout(who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", "/oauth/logout", timeout=25.0)
        harness.evidence.append("assistant_oauth_logged_out", {}, operator=who)
        return res

    @app.get("/api/assistant/codex/oauth/status")
    async def assistant_codex_oauth_status(who: str = Depends(operator)) -> dict:
        return await assistant_call("GET", "/codex/oauth/status")

    @app.post("/api/assistant/codex/oauth/start")
    async def assistant_codex_oauth_start(who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", "/codex/oauth/start", timeout=30.0)
        harness.evidence.append("assistant_codex_oauth_started", {"state": res.get("state")}, operator=who)
        return res

    @app.post("/api/assistant/codex/oauth/cancel")
    async def assistant_codex_oauth_cancel(who: str = Depends(operator)) -> dict:
        return await assistant_call("POST", "/codex/oauth/cancel")

    @app.post("/api/assistant/codex/oauth/logout")
    async def assistant_codex_oauth_logout(who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", "/codex/oauth/logout", timeout=25.0)
        harness.evidence.append("assistant_codex_oauth_logged_out", {}, operator=who)
        return res

    # -- Google Antigravity CLI sign-in (the code the operator pastes goes on to the CLI; it is
    #    never written to the evidence log) --

    @app.get("/api/assistant/agy/oauth/status")
    async def assistant_agy_oauth_status(who: str = Depends(operator)) -> dict:
        return await assistant_call("GET", "/agy/oauth/status")

    @app.post("/api/assistant/agy/oauth/start")
    async def assistant_agy_oauth_start(who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", "/agy/oauth/start", timeout=30.0)
        harness.evidence.append("assistant_agy_oauth_started", {"state": res.get("state")}, operator=who)
        return res

    @app.post("/api/assistant/agy/oauth/code")
    async def assistant_agy_oauth_code(body: dict, who: str = Depends(operator)) -> dict:
        code = str(body.get("code") or "")[:4096]
        res = await assistant_call("POST", "/agy/oauth/code", timeout=45.0, json={"code": code})
        harness.evidence.append("assistant_agy_oauth_code_sent", {"state": res.get("state")}, operator=who)
        return res

    @app.post("/api/assistant/agy/oauth/cancel")
    async def assistant_agy_oauth_cancel(who: str = Depends(operator)) -> dict:
        return await assistant_call("POST", "/agy/oauth/cancel")

    @app.post("/api/assistant/agy/oauth/logout")
    async def assistant_agy_oauth_logout(who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", "/agy/oauth/logout", timeout=30.0)
        harness.evidence.append("assistant_agy_oauth_logged_out", {}, operator=who)
        return res

    # -- Murder of Crows (parallel scoped workers) --

    @app.get("/api/murder/role")
    async def murder_role() -> dict:
        if not settings.assistant_url:
            return {"configured": False}
        return await assistant_call("GET", "/murder/role")

    @app.post("/api/murder/role")
    async def murder_set_role(body: MurderRoleBody, who: str = Depends(operator)) -> dict:
        payload: dict = {"provider": body.provider, "model": body.model, "override": body.override}
        if body.limits is not None:
            payload["limits"] = body.limits
        if body.thinking is not None:
            payload["thinking"] = body.thinking
        if body.effort is not None:
            payload["effort"] = body.effort
        res = await assistant_call("POST", "/murder/role", json=payload)
        harness.evidence.append(
            "crow_role_changed",
            {
                "provider": res.get("provider"),
                "model": res.get("model"),
                "limits": res.get("limits"),
                "thinking": res.get("thinking"),
                "effort": res.get("effort"),
                "ready": bool(res.get("ready")),
                "model_verified": bool(res.get("model_verified")),
            },
            operator=who,
        )
        return res

    @app.get("/api/murder")
    async def murder_status(murder_id: str = "") -> dict:
        if not settings.assistant_url:
            return {"configured": False, "murders": 0, "active": 0, "queued": 0, "ended": 0, "crows": []}
        params = {"murder_id": murder_id} if murder_id else None
        res = await assistant_call("GET", "/murder", params=params)
        return harness.record_murder_views(res)

    @app.post("/api/murder/stop")
    async def murder_stop(body: MurderStopBody | None = None, who: str = Depends(operator)) -> dict:
        mid = body.murder_id if body and body.murder_id else None
        revoked = harness.crows.revoke_murder(mid) if mid else harness.crows.revoke_all()
        res = await assistant_call("POST", "/murder/stop", json={"murder_id": mid} if mid else {})
        harness.evidence.append(
            "murder_stopped",
            {"murder": mid, "stopped": int(res.get("stopped") or 0), "revoked": revoked},
            operator=who,
        )
        return res

    @app.post("/api/murder/local_reject")
    async def murder_local_reject(
        body: CrowLocalRejectBody,
        authorization: str = Header(default=""),
    ) -> dict:
        """Record an AUGUR local rejection (unknown tool name or malformed JSON) into evidence.jsonl.

        Authenticated strictly by the active crow's bearer lease so identity is derived from core
        and metadata only (no tool arguments, no secrets) reaches the audit trail.
        """
        tok = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        lease = harness.crows.lookup(tok) if tok else None
        if lease is None:
            raise HTTPException(401, "active crow bearer lease required")
        reason = body.reason.strip()
        if reason not in ("unknown_tool", "invalid_json"):
            raise HTTPException(422, "reason must be unknown_tool or invalid_json")
        tool_clipped = (body.tool or "").strip()[:80]
        # a call AUGUR turned down itself never reached the tools, but it counts against the
        # crow's tool calls there: count it here too, so that `crow_budget` says the same
        harness.crows.count_call(lease.crow_id)
        harness.evidence.append(
            "crow_local_reject",
            {
                "murder": lease.murder_id,
                "crow": lease.crow_id,
                "name": lease.name,
                "tool": tool_clipped,
                "reason": reason,
            },
            operator=f"crow:{lease.name}",
        )
        return {"ok": True}

    # -- Models on the operator's own machine: the one opening in the assistant's firewall that
    # the operator may change while the stack runs (assistant_gate.py). core asks the gate over a
    # socket the assistant container does not have.

    def host_llm_view(state: dict) -> dict:
        return {
            **({"environment": state["host_llm_environment"]} if "host_llm_environment" in state else {}),
            **({"reset_problem": state["host_llm_reset_problem"]} if "host_llm_reset_problem" in state else {}),
            "available": True,
            "reason": "",
            "allowed": bool(state.get("host_llm_allowed")),
            "ports": [int(p) for p in state.get("host_llm_ports") or []],
            "addresses": [str(a) for a in state.get("host_llm_ips") or []],
            "source": str(state.get("host_llm_source") or ""),
            "locked": bool(state.get("locked")),
            "problem": str(state.get("problem") or ""),
        }

    @app.get("/api/assistant/host-llm")
    async def host_llm_state(who: str = Depends(operator)) -> dict:
        try:
            return host_llm_view(await harness.assistant_gate.host_llm())
        except GateClientError as exc:
            return {"available": False, "reason": str(exc)[:300], "allowed": False, "ports": [], "addresses": [],
                    "source": "", "locked": False, "problem": ""}

    @app.post("/api/assistant/host-llm/reset")
    async def host_llm_reset(body: HostLLMReset, who: str = Depends(operator)) -> dict:
        try:
            view = host_llm_view(await harness.assistant_gate.reset_host_llm(body.model_dump()))
        except GateClientError as exc:
            raise HTTPException(exc.status if exc.status in (400, 409) else 502, str(exc)[:300]) from exc
        if (not view["locked"] or view["source"] != "environment"
                or view["allowed"] != body.environment.allow or view["ports"] != body.environment.ports):
            raise HTTPException(502, "The gate did not confirm restoration of the environment settings.")
        harness.evidence.append(
            "assistant_host_llm_reset",
            {key: view[key] for key in ("source", "allowed", "ports", "addresses")},
            operator=who,
        )
        return view

    @app.post("/api/assistant/host-llm")
    async def host_llm_set(body: HostLLMBody, who: str = Depends(operator)) -> dict:
        try:
            ports = list(check_operator_ports(body.ports))
        except HostLLMError as exc:
            raise HTTPException(400, str(exc)) from exc
        if body.allow and not ports:
            raise HTTPException(400, "name at least one port")
        try:
            view = host_llm_view(await harness.assistant_gate.set_host_llm(body.allow, ports))
        except GateClientError as exc:
            raise HTTPException(exc.status if exc.status == 400 else 502, str(exc)[:300]) from exc
        if (not view["locked"] or view["source"] != "operator"
                or view["allowed"] != body.allow or view["ports"] != ports):
            raise HTTPException(502, "The gate did not confirm the requested host port settings.")
        harness.evidence.append(
            "assistant_host_llm_changed",
            {"allowed": view["allowed"], "ports": view["ports"], "addresses": view["addresses"]},
            operator=who,
        )
        return view

    # -- Local Models (one-click Ollama management & activation) --

    @app.get("/api/local-llm/status")
    async def local_llm_status(endpoint: str = "") -> dict:
        if not settings.assistant_url:
            return {"configured": False, "reachable": False, "endpoints": [], "catalog": [], "custom_installed": []}
        params = {"endpoint": endpoint} if endpoint else None
        return await assistant_call("GET", "/local-llm/status", params=params, timeout=10.0)

    @app.post("/api/local-llm/pull")
    async def local_llm_pull(body: LocalLLMPullBody, who: str = Depends(operator)) -> dict:
        payload: dict = {"model": body.model}
        if body.endpoint:
            payload["endpoint"] = body.endpoint
        res = await assistant_call("POST", "/local-llm/pull", json=payload, timeout=15.0)
        harness.evidence.append(
            "local_llm_pull_started",
            {"model": res.get("model"), "endpoint": res.get("endpoint"), "status": res.get("status")},
            operator=who,
        )
        return res

    @app.post("/api/local-llm/pull/cancel")
    async def local_llm_pull_cancel(who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", "/local-llm/pull/cancel", timeout=15.0)
        harness.evidence.append("local_llm_pull_cancelled", {"cancelled": bool(res.get("cancelled"))}, operator=who)
        return res

    @app.post("/api/local-llm/delete")
    async def local_llm_delete(body: LocalLLMDeleteBody, who: str = Depends(operator)) -> dict:
        payload: dict = {"model": body.model}
        if body.endpoint:
            payload["endpoint"] = body.endpoint
        res = await assistant_call("POST", "/local-llm/delete", json=payload, timeout=35.0)
        harness.evidence.append(
            "local_llm_deleted",
            {"model": res.get("model"), "endpoint": res.get("endpoint")},
            operator=who,
        )
        return res

    @app.post("/api/local-llm/keep-alive")
    async def local_llm_keep_alive(body: LocalLLMKeepAliveBody, who: str = Depends(operator)) -> dict:
        res = await assistant_call("POST", "/local-llm/keep-alive", json={"seconds": body.seconds}, timeout=15.0)
        harness.evidence.append("local_llm_keep_alive_set", {"seconds": body.seconds}, operator=who)
        return res

    @app.post("/api/local-llm/use")
    async def local_llm_use(body: LocalLLMUseBody, who: str = Depends(operator)) -> dict:
        payload: dict = {"model": body.model, "role": body.role}
        if body.endpoint:
            payload["endpoint"] = body.endpoint
        res = await assistant_call("POST", "/local-llm/use", json=payload, timeout=15.0)
        harness.evidence.append(
            "local_llm_activated",
            {
                "role": res.get("role"),
                "provider": res.get("provider"),
                "model": res.get("model"),
                "endpoint": res.get("endpoint"),
            },
            operator=who,
        )
        return res

    @app.get("/api/intel/status")
    def intel_status() -> dict:
        status = harness.intel_cache.status()
        matched = harness.intel.match_hosts(harness.store.hosts)
        status["matches_summary"] = matched["summary"]
        return status

    @app.post("/api/intel/sync")
    async def intel_sync(who: str = Depends(operator)) -> dict:
        status = await run_in_threadpool(harness.intel_cache.sync_online)
        harness.evidence.append(
            "intel_synced",
            {
                "total_advisories": status.get("total_advisories", 0),
                "kev_count": status.get("kev_count", 0),
                "epss_enriched": status.get("epss_enriched", 0),
            },
            operator=who,
        )
        matched = harness.intel.match_hosts(harness.store.hosts)
        status["matches_summary"] = matched["summary"]
        return status

    @app.post("/api/intel/import")
    def intel_import(body: IntelImportBody, who: str = Depends(operator)) -> dict:
        try:
            status = harness.intel_cache.import_bundle(body.content)
        except IntelError as exc:
            raise HTTPException(400, str(exc)) from exc
        harness.evidence.append(
            "intel_imported",
            {"imported": status.get("imported", 0), "total_advisories": status.get("total_advisories", 0)},
            operator=who,
        )
        matched = harness.intel.match_hosts(harness.store.hosts)
        status["matches_summary"] = matched["summary"]
        return status

    @app.get("/api/intel/matches")
    def intel_matches(
        host: str = "",
        kev_only: bool = False,
        exact_only: bool = False,
        min_epss: float = 0.0,
        include_dismissed: bool = False,
    ) -> dict:
        return harness.intel.match_hosts(
            harness.store.hosts,
            host_filter=host,
            kev_only=kev_only,
            exact_only=exact_only,
            min_epss=min_epss,
            include_dismissed=include_dismissed,
        )

    @app.post("/api/intel/triage")
    def intel_triage(body: IntelTriageBody, who: str = Depends(operator)) -> dict:
        try:
            rec = harness.intel.set_triage(body.match_id, body.status, note=body.note, operator=who)
        except IntelError as exc:
            raise HTTPException(400, str(exc)) from exc
        harness.evidence.append(
            "intel_triaged",
            {"match_id": rec["match_id"], "status": rec["status"]},
            operator=who,
        )
        return rec

    @app.get("/api/intel/catalog")
    def intel_catalog(q: str = "", kev_only: bool = False, min_epss: float = 0.0, limit: int = 100) -> dict:
        items = harness.intel_cache.search(q, kev_only=kev_only, min_epss=min_epss, limit=limit)
        return {"items": items, "total": len(items)}

    @app.get("/api/exploration")
    def get_exploration(host: str = "") -> dict:
        graph = build_exploration_graph(harness.store, host_filter=host)
        graph["storage"] = harness.store.db_stats()
        return graph

    @app.post("/api/exploration/note")
    def add_exploration_note(body: ExplorationNoteBody, who: str = Depends(operator)) -> dict:
        try:
            rec = record_exploration_note(
                harness.store,
                asset=body.asset,
                kind=body.kind,
                status=body.status,
                title=body.title,
                reason=body.reason,
                plan_id=body.plan_id,
                author=who,
            )
        except ExplorationError as exc:
            raise HTTPException(400, str(exc)) from exc
        harness.evidence.append(
            "exploration_note",
            {"id": rec["id"], "asset": rec["asset"], "status": rec["status"]},
            operator=who,
        )
        return rec

    @app.get("/api/network")
    async def network() -> dict:
        return await harness.network()

    @app.post("/api/killswitch")
    async def killswitch(body: KillBody, who: str = Depends(operator)) -> dict:
        if harness.stopping:
            raise HTTPException(409, "Emergency shutdown is still in progress.")
        errors = []
        if body.engaged:
            if proposer:
                proposer.pause_on_stop()
            errors = await harness.kill(who, assistant_call=assistant_call if settings.assistant_url else None)
        else:
            if harness.store.shutdown_errors:
                raise HTTPException(409, "Retry the incomplete shutdown before releasing the kill switch.")
            harness.playbooks.release(who)
        if errors:
            return {"kill_switch": True, "shutdown_errors": errors}
        return {"kill_switch": harness.store.kill_switch}

    @app.get("/api/evidence")
    async def evidence(limit: int = 200) -> dict:
        return await asyncio.to_thread(harness.evidence.verified_tail, max(1, min(limit, 2000)))

    @app.post("/api/evidence/issues/ack")
    async def ack_harness_issues(who: str = Depends(operator)) -> dict:
        open_issues = harness.evidence.open_harness_issues()
        if not open_issues:
            return {"acknowledged": 0}
        harness.evidence.append(
            "harness_issues_acknowledged",
            {"count": len(open_issues), "through_seq": open_issues[0]["seq"]},
            operator=who,
        )
        return {"acknowledged": len(open_issues)}

    async def _sync_lab(wg_config: str, cidrs: list[str]) -> dict:
        if harness.config.kind.value != "lab":
            raise LabError("Sync requires an active lab engagement.", 409)
        name = harness.config.engagement
        try:
            harness.ensure_idle()
            info = harness.manager.upload_vpn_file(name, "ludus-wg0.conf", wg_config.encode("utf-8"))
            detail = harness.manager.read_detail(name)
            cfg_dict = dict(detail["config"])
            in_scope = dict(cfg_dict.get("in_scope") or {})
            merged_cidrs = list(in_scope.get("cidrs") or [])
            for cidr in cidrs:
                if cidr not in merged_cidrs:
                    merged_cidrs.append(cidr)
            in_scope["cidrs"] = merged_cidrs
            cfg_dict["in_scope"] = in_scope
            egress = dict(cfg_dict.get("egress") or {})
            chain = [
                h for h in (egress.get("chain") or [])
                if not (isinstance(h, dict) and h.get("name") == "ludus")
            ]
            chain.append({"name": "ludus", "type": "wireguard", "config": info["path"], "adapter": "wg0"})
            egress["chain"] = chain
            egress["adapter"] = "wg0"
            cfg_dict["egress"] = egress
            cfg, _ = harness.manager.save_config(cfg_dict, create=False, activate=True)
            harness.evidence.append(
                "engagement_synced_from_lab",
                {"engagement": cfg.engagement, "cidrs": merged_cidrs, "vpn_file": info["path"]},
                operator="operator",
            )
        except EngagementError as exc:
            raise LabError(str(exc), 400) from None
        await _kick_gate()
        return {"ok": True, "engagement": name, "cidrs": merged_cidrs, "vpn_file": info["path"]}

    async def _switch_lab(range_id: str, wg_config: str, cidrs: list[str], excluded: list[str], who: str) -> dict:
        """Make the lab engagement of a Ludus range the active engagement, creating it the first
        time. The engagement is named after the range and is always of kind lab: an engagement
        of that name that is anything else is left alone and the switch is refused."""
        name = lab_engagement_name(range_id)
        was_active = harness.config.engagement
        try:
            harness.ensure_idle()
            try:
                cfg_dict = dict(harness.manager.read_detail(name)["config"])
                created = False
            except EngagementError:
                created = True
                cfg_dict = {
                    "engagement": name,
                    "kind": "lab",
                    "authorization": {
                        "purpose": f"Own lab range {range_id} on Ludus, used to try techniques and tools "
                                   "before they are used on an engagement",
                        "authorized_by": "the operator, who owns and runs the range",
                        "reference": "own lab, no client",
                    },
                }
            if cfg_dict.get("kind") != "lab":
                raise LabError(f"Engagement {name} exists and is not a lab engagement. Nothing was changed.", 409)
            if created:
                harness.manager.save_config(cfg_dict, create=True, activate=False)
            info = harness.manager.upload_vpn_file(name, "ludus-wg0.conf", wg_config.encode("utf-8"))
            in_scope = dict(cfg_dict.get("in_scope") or {})
            in_scope["cidrs"] = list(dict.fromkeys([*(in_scope.get("cidrs") or []), *cidrs]))
            cfg_dict["in_scope"] = in_scope
            out = dict(cfg_dict.get("excluded") or {})
            out["cidrs"] = list(dict.fromkeys([*(out.get("cidrs") or []), *excluded]))
            cfg_dict["excluded"] = out
            egress = dict(cfg_dict.get("egress") or {})
            chain = [h for h in (egress.get("chain") or []) if not (isinstance(h, dict) and h.get("name") == "ludus")]
            chain.append({"name": "ludus", "type": "wireguard", "config": info["path"], "adapter": "wg0"})
            egress["chain"] = chain
            egress["adapter"] = "wg0"
            cfg_dict["egress"] = egress
            cfg, _ = harness.manager.save_config(cfg_dict, create=False, activate=True)
            harness.evidence.append(
                "lab_switched",
                {"engagement": cfg.engagement, "range_id": range_id, "created": created, "from": was_active,
                 "in_scope_cidrs": list(cfg.in_scope.cidrs), "excluded_cidrs": list(cfg.excluded.cidrs),
                 "vpn_file": info["path"]},
                operator=who,
            )
        except EngagementError as exc:
            raise LabError(str(exc), 400) from None
        await _kick_gate()
        return {"ok": True, "engagement": cfg.engagement, "created": created, "was_active": was_active,
                "cidrs": list(cfg.in_scope.cidrs), "excluded": list(cfg.excluded.cidrs), "vpn_file": info["path"]}

    lab_service = LudusLab(
        harness.settings.data_dir,
        engagement_kind=lambda: harness.config.kind.value,
        on_sync=_sync_lab,
        on_switch=_switch_lab,
    )
    app.state.lab = lab_service
    def _record_lab(kind: str, payload: dict, who: str) -> None:
        # Building and destroying a range is kept in the evidence log of a lab engagement. It is
        # not written into a client's record: it is no part of that work.
        if harness.config.kind.value == "lab":
            harness.evidence.append(kind, payload, operator=who)

    app.include_router(build_lab_router(lambda: app.state.lab, operator, _record_lab))

    # -- out-of-tree plugins: the catalog, the operator's approval of a manifest digest, and a plan ---

    @app.get("/api/plugins")
    async def get_plugins() -> dict:
        return list_custom_plugins(harness.playbooks)

    @app.get("/api/plugins/review")
    async def plugin_review(who: str = Depends(operator)) -> dict:
        """Include prior approvals even when the plugin has been removed or fails validation."""
        try:
            entries = plugin_sdk.load_approved(approved_plugins_path(harness.playbooks))
        except plugin_sdk.PluginError as exc:
            raise HTTPException(409, str(exc)) from None
        return {
            **list_custom_plugins(harness.playbooks),
            "engagement": harness.config.engagement,
            "approvals": [{"id": record.get("plugin_id"), "digest": digest,
                           "version": record.get("plugin_version", "")} for digest, record in entries.items()
                          if record.get("plugin_id")],
        }

    def check_plugin_review(review: PluginReviewBody | None, digest: str) -> None:
        if review and (review.engagement != harness.config.engagement or review.digest != digest):
            raise HTTPException(409, "The active engagement or digest changed. Refresh and review again.")

    @app.post("/api/plugins/{plugin_id}/approve")
    async def approve_custom_plugin(plugin_id: str, review: PluginReviewBody | None = None,
                                    who: str = Depends(operator)) -> dict:
        """Approve the plugin as it is on disk now: its manifest digest is what is recorded, so
        any later change to any of its files needs a new approval."""
        root = harness.settings.plugins_dir
        if root is None or not root.is_dir():
            raise HTTPException(409, "no plugin directory is configured (TH_PLUGINS_DIR)")
        try:
            plugin = plugin_sdk.load_plugin(plugin_sdk.plugin_dir(root, plugin_id))
            check_plugin_review(review, plugin.digest)
            approved = plugin_sdk.approve_plugin(approved_plugins_path(harness.playbooks), plugin, approved_by=who)
        except plugin_sdk.PluginError as exc:
            raise HTTPException(400, str(exc)) from None
        except OSError as exc:
            raise HTTPException(409, f"the approval could not be written beside the engagement's scope: {exc.strerror or exc}") from None
        harness.evidence.append(
            "plugin_approved",
            {"plugin_id": plugin.id, "version": plugin.version, "digest": plugin.digest,
             "action_class": plugin.action_class.value},
            operator=who,
        )
        return {"approved": approved[plugin.digest], "digest": plugin.digest, **list_custom_plugins(harness.playbooks)}

    @app.post("/api/plugins/{plugin_id}/revoke")
    async def revoke_custom_plugin(plugin_id: str, review: PluginReviewBody | None = None,
                                   who: str = Depends(operator)) -> dict:
        """Withdraw the approval of every digest of this plugin. It need not be on disk any more."""
        try:
            plugin_sdk.check_plugin_id(plugin_id)
            path = approved_plugins_path(harness.playbooks)
            if review:
                entry = plugin_sdk.load_approved(path).get(review.digest, {})
                check_plugin_review(review, review.digest if entry.get("plugin_id") == plugin_id else "")
                removed = plugin_sdk.revoke_plugin(path, digest=review.digest)
            else:
                removed = plugin_sdk.revoke_plugin(path, plugin_id=plugin_id)
        except plugin_sdk.PluginError as exc:
            raise HTTPException(400, str(exc)) from None
        except OSError as exc:
            raise HTTPException(409, f"the approval could not be withdrawn: {exc.strerror or exc}") from None
        if removed:
            harness.evidence.append("plugin_revoked", {"plugin_id": plugin_id, "digests": removed}, operator=who)
        return {"revoked": removed, **list_custom_plugins(harness.playbooks)}

    @app.post("/api/plans/plugin")
    async def propose_plugin_plan(body: PluginPlanBody, who: str = Depends(operator)) -> dict:
        try:
            plan = create_plugin_plan(
                harness.playbooks, body.plugin_id, body.targets, body.arguments,
                credential_id=body.credential_id, cleanup=body.cleanup, requested_by=who,
            )
        except PlaybookError as exc:
            raise HTTPException(400, str(exc)) from None
        return plan.model_dump(mode="json")

    # MCP endpoint for the brain, served at /mcp on the same port.
    app.router.routes.extend(mcp_app.routes)

    if settings.gui_dir and settings.gui_dir.is_dir():
        app.mount("/", StaticFiles(directory=settings.gui_dir, html=True), name="gui")

    return app
