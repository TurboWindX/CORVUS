"""Configuration, read from TH_* environment variables."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field


class Settings(BaseModel):
    engagement_dir: Path = Path("engagements/demo")
    engagements_dir: Path | None = None
    lock_scope: bool = False
    data_dir: Path = Path("data")
    gui_dir: Path | None = None
    plugins_dir: Path | None = None

    bind: str = "127.0.0.1"
    port: int = 8787
    # Host header values accepted by the core (DNS-rebinding guard).
    allowed_hosts: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost"])

    runner_url: str = "http://127.0.0.1:8790"
    runner_bind: str = "127.0.0.1"
    runner_port: int = 8790
    # Network between core and runner; hidden from the reachability view.
    control_net: str | None = None
    # Where the runner asks for the egress lock state (the gate shares its network namespace).
    egress_gate: str | None = None
    gate_port: int = 8791
    # Private Unix domain socket shared ONLY between core and gate (never runner) for mutating pivot ops.
    gate_ctl_sock: str | None = None
    # The other private socket: core and the pivot-ssh container only (never gate, never runner). An
    # `ssh_tun` pivot's login goes down it; unset: only ligolo pivots can be made.
    pivot_ctl_sock: str | None = None
    # The control socket of the assistant's own firewall (assistant_gate.py): on a volume core and
    # assistant-gate mount and the assistant does not.
    assistant_gate_ctl_sock: str | None = None
    # Set only for a core inside the Hyper-V VM of vantage/hyperv/: where the host writes what it
    # read of the fence on the VM's uplink (vantage_report.py). Unset: nothing is shown or read.
    vantage_report: Path | None = None
    # Pinned ligolo-ng proxy binary path inside the gate container.
    ligolo_proxy_bin: str = "/usr/local/bin/ligolo-proxy"
    # The assistant service (Claude Code in its own container). Unset: no chat panel.
    assistant_url: str | None = None
    assistant_bind: str = "127.0.0.1"
    assistant_port: int = 8792
    # Optional fixed assistant token (TH_MCP_TOKEN). Core generates one if unset.
    mcp_token: str | None = None

    max_plan_addresses: int = 65536
    job_timeout_s: int = 7200
    max_parallel_jobs: int = 2
    # How long the runner keeps a finished job (its result is often made of secrets) after it ended.
    # The core polls about once a second and reads a finished job within moments of it ending.
    job_retention_s: int = Field(default=900, ge=60)

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ
        values: dict = {}
        mapping = {
            "TH_ENGAGEMENT_DIR": "engagement_dir",
            "TH_ENGAGEMENTS_DIR": "engagements_dir",
            "TH_DATA_DIR": "data_dir",
            "TH_GUI_DIR": "gui_dir",
            "TH_PLUGINS_DIR": "plugins_dir",
            "TH_BIND": "bind",
            "TH_PORT": "port",
            "TH_RUNNER_URL": "runner_url",
            "TH_RUNNER_BIND": "runner_bind",
            "TH_RUNNER_PORT": "runner_port",
            "TH_CONTROL_NET": "control_net",
            "TH_EGRESS_GATE": "egress_gate",
            "TH_GATE_PORT": "gate_port",
            "TH_GATE_CTL_SOCK": "gate_ctl_sock",
            "TH_PIVOT_CTL_SOCK": "pivot_ctl_sock",
            "TH_ASSISTANT_GATE_CTL_SOCK": "assistant_gate_ctl_sock",
            "TH_VANTAGE_REPORT": "vantage_report",
            "TH_LIGOLO_PROXY": "ligolo_proxy_bin",
            "TH_ASSISTANT_URL": "assistant_url",
            "TH_ASSISTANT_BIND": "assistant_bind",
            "TH_ASSISTANT_PORT": "assistant_port",
            "TH_MCP_TOKEN": "mcp_token",
            "TH_MAX_PLAN_ADDRESSES": "max_plan_addresses",
            "TH_JOB_TIMEOUT_S": "job_timeout_s",
            "TH_MAX_PARALLEL_JOBS": "max_parallel_jobs",
            "TH_JOB_RETENTION_S": "job_retention_s",
        }
        for key, field in mapping.items():
            if env.get(key):
                values[field] = env[key]
        if env.get("TH_ALLOWED_HOSTS"):
            hosts = [h.strip() for h in env["TH_ALLOWED_HOSTS"].split(",") if h.strip()]
            if hosts:
                values["allowed_hosts"] = hosts
        if env.get("TH_LOCK_SCOPE", "").strip().lower() not in ("", "0", "false", "no"):
            values["lock_scope"] = True
        return cls(**values)
