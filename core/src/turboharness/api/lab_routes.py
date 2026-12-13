"""Mount with a LudusLab dependency and the application's operator dependency."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from typing import Annotated

from pydantic import BaseModel, Field, SecretStr, StrictBool, StrictInt

from ..lab_ludus import LabError, LudusLab, probe_cert


class Connection(BaseModel):
    base_url: str
    user_id: str = ""
    cert_sha256: str
    api_key: SecretStr | None = None


class Probe(BaseModel):
    base_url: str


Words = list[Annotated[str, Field(max_length=253)]]


class Snapshot(BaseModel):
    name: str
    vmids: list[StrictInt] | None = Field(default=None, max_length=128)
    description: str = Field(default="", max_length=300)
    include_ram: StrictBool | None = None


class SnapshotPick(BaseModel):
    name: str
    vmids: list[StrictInt] | None = Field(default=None, max_length=128)


class Testing(BaseModel):
    enabled: StrictBool


class RangeChoice(BaseModel):
    range_id: str = Field(max_length=64)


class Switch(BaseModel):
    range_id: str = Field(min_length=1, max_length=64)
    power_on: StrictBool = False


class Power(BaseModel):
    on: StrictBool
    machines: Words | None = Field(default=None, max_length=64)


class Access(BaseModel):
    allow: StrictBool
    domains: Words = Field(default_factory=list, max_length=64)
    ips: Words = Field(default_factory=list, max_length=64)


class DestroyVM(BaseModel):
    vmid: StrictInt
    name: str = Field(min_length=1, max_length=100)


class BlueprintSave(BaseModel):
    blueprint_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=300)


class RangeNew(BaseModel):
    range_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=300)


class RangeGone(BaseModel):
    range_id: str = Field(min_length=1, max_length=64)
    confirm: str = Field(max_length=64)


class TemplateBuild(BaseModel):
    names: Words = Field(min_length=1, max_length=16)


class AnsibleChange(BaseModel):
    kind: str = Field(max_length=16)
    name: str = Field(min_length=1, max_length=200)
    install: StrictBool
    version: str = Field(default="", max_length=32)
    force: StrictBool = False


class RangeConfig(BaseModel):
    config: str = Field(min_length=1, max_length=300_000)
    force: StrictBool = False


class ConfigText(BaseModel):
    config: str = Field(min_length=1, max_length=300_000)


class Deploy(BaseModel):
    snapshot: str = Field(default="", max_length=40)
    tags: Words = Field(default_factory=list, max_length=64)
    only_roles: Words = Field(default_factory=list, max_length=64)
    limit: Words = Field(default_factory=list, max_length=64)


class Destroy(BaseModel):
    range_id: str = Field(min_length=1, max_length=64)


class LabRoute(APIRoute):
    def get_route_handler(self):
        handle = super().get_route_handler()

        async def protected(request: Request):
            try:
                response = await handle(request)
            except LabError as exc:
                raise HTTPException(exc.status, str(exc)) from None
            except RequestValidationError:
                # FastAPI's default validation detail includes the rejected input.
                raise HTTPException(422, "Invalid lab request.") from None
            response.headers["Cache-Control"] = "no-store"
            return response

        return protected


def build_lab_router(get_service, require_operator, record=lambda kind, payload, who: None) -> APIRouter:
    """`record(kind, payload, who)` is told of what changes a range (config set, deploy started or
    aborted, VMs destroyed), for the application to keep in its own record."""
    router = APIRouter(prefix="/api/lab", dependencies=[Depends(require_operator)], route_class=LabRoute)
    service = Depends(get_service)

    @router.get("/config")
    async def config(lab: LudusLab = service):
        return lab.config()

    @router.post("/config")
    async def configure(body: Connection, lab: LudusLab = service):
        key = body.api_key.get_secret_value() if body.api_key is not None else None
        return lab.configure(body.base_url, body.user_id, body.cert_sha256, key)

    @router.post("/probe-cert")
    async def probe(body: Probe):
        return await probe_cert(body.base_url)

    @router.get("/range")
    async def current_range(lab: LudusLab = service):
        return await lab.get_range()

    @router.post("/sync")
    async def sync(lab: LudusLab = service):
        return await lab.sync_to_lab_engagement()

    @router.get("/snapshots")
    async def snapshots(lab: LudusLab = service):
        return await lab.list_snapshots()

    @router.post("/snapshots")
    async def snapshot(body: Snapshot, lab: LudusLab = service):
        return await lab.create_snapshot(body.name, body.vmids, description=body.description,
                                         include_ram=body.include_ram)

    @router.post("/snapshots/revert")
    async def revert(body: SnapshotPick, lab: LudusLab = service):
        return await lab.revert_snapshot(body.name, body.vmids)

    @router.post("/snapshots/remove")
    async def remove(body: SnapshotPick, lab: LudusLab = service):
        return await lab.remove_snapshot(body.name, body.vmids)

    @router.post("/testing")
    async def testing(body: Testing, lab: LudusLab = service):
        return await lab.set_testing(body.enabled)

    @router.get("/ranges")
    async def ranges(lab: LudusLab = service):
        return await lab.list_ranges()

    @router.post("/ranges/select")
    async def select(body: RangeChoice, lab: LudusLab = service):
        return await lab.select_range(body.range_id)

    @router.post("/power")
    async def power(body: Power, lab: LudusLab = service):
        return await lab.set_power(body.on, machines=body.machines)

    @router.post("/testing/access")
    async def access(body: Access, lab: LudusLab = service):
        return await lab.testing_access(body.allow, domains=body.domains, ips=body.ips)

    @router.post("/vm/destroy")
    async def destroy_vm(body: DestroyVM, lab: LudusLab = service, who: str = Depends(require_operator)):
        done = await lab.destroy_vm(body.vmid, body.name)
        record("lab_vm_destroyed", {"range_id": done["range_id"], "vm": done["vm"]}, who)
        return done

    @router.get("/export")
    async def export(kind: str = Query(max_length=16), lab: LudusLab = service):
        return await lab.export(kind)

    @router.get("/logs/history")
    async def log_history(lab: LudusLab = service):
        return {"history": await lab.log_history()}

    @router.get("/logs/history/{entry}")
    async def log_entry(entry: str, lab: LudusLab = service):
        return await lab.log_entry(entry)

    @router.post("/blueprints/save")
    async def save_blueprint(body: BlueprintSave, lab: LudusLab = service):
        return await lab.save_blueprint(body.blueprint_id, body.name, body.description)

    @router.post("/ranges/create")
    async def create_range(body: RangeNew, lab: LudusLab = service, who: str = Depends(require_operator)):
        done = await lab.create_range(body.range_id, body.name, body.description)
        record("lab_range_created", {"range_id": done["range_id"]}, who)
        return done

    @router.post("/ranges/delete")
    async def delete_range(body: RangeGone, lab: LudusLab = service, who: str = Depends(require_operator)):
        done = await lab.delete_range(body.range_id, body.confirm)
        record("lab_range_deleted", {"range_id": done["range_id"]}, who)
        return done

    @router.get("/templates")
    async def templates(cursor: int = Query(default=0, ge=0), lab: LudusLab = service):
        return await lab.templates_status(cursor)

    @router.post("/templates/build")
    async def build_templates(body: TemplateBuild, lab: LudusLab = service, who: str = Depends(require_operator)):
        done = await lab.build_templates(body.names)
        record("lab_templates_build_started", {"templates": done["templates"]}, who)
        return done

    @router.post("/templates/abort")
    async def abort_templates(lab: LudusLab = service):
        return await lab.abort_templates()

    @router.get("/ansible")
    async def ansible(lab: LudusLab = service):
        return {"items": await lab.list_ansible()}

    @router.post("/ansible")
    async def change_ansible(body: AnsibleChange, lab: LudusLab = service, who: str = Depends(require_operator)):
        done = await lab.change_ansible(body.kind, body.name, install=body.install, version=body.version, force=body.force)
        record("lab_ansible_changed", {k: done[k] for k in ("kind", "name", "installed")}, who)
        return done

    @router.get("/build")
    async def build(lab: LudusLab = service):
        return await lab.get_build()

    @router.get("/build/source")
    async def source(source: str = Query(max_length=140), lab: LudusLab = service):
        return await lab.get_source(source)

    @router.post("/build/check")
    async def check(body: ConfigText, lab: LudusLab = service):
        return await lab.check(body.config)

    @router.post("/build/config")
    async def set_config(body: RangeConfig, lab: LudusLab = service, who: str = Depends(require_operator)):
        done = await lab.set_config(body.config, force=body.force)
        record("lab_config_set", {k: done[k] for k in ("range_id", "sha256")} | {
            "vms": done["check"]["vms"], "ram_gb": done["check"]["ram_gb"]}, who)
        return done

    @router.get("/deploy")
    async def deploy_status(cursor: int = Query(default=0, ge=0), lab: LudusLab = service):
        return await lab.deploy_status(cursor)

    @router.post("/deploy")
    async def deploy(body: Deploy, lab: LudusLab = service, who: str = Depends(require_operator)):
        started = await lab.deploy(snapshot=body.snapshot, tags=body.tags, only_roles=body.only_roles, limit=body.limit)
        record("lab_deploy_started", {"range_id": started["range_id"], "snapshot_after": started["snapshot"],
                                      "tags": body.tags, "only_roles": body.only_roles, "limit": body.limit}, who)
        return started

    @router.post("/deploy/abort")
    async def abort(lab: LudusLab = service, who: str = Depends(require_operator)):
        done = await lab.abort_deploy()
        record("lab_deploy_aborted", {"range_id": done["range_id"]}, who)
        return done

    @router.post("/destroy")
    async def destroy(body: Destroy, lab: LudusLab = service, who: str = Depends(require_operator)):
        done = await lab.destroy_vms(body.range_id)
        record("lab_vms_destroyed", {"range_id": done["range_id"]}, who)
        return done

    @router.post("/switch")
    async def switch(body: Switch, lab: LudusLab = service, who: str = Depends(require_operator)):
        return await lab.switch_to(body.range_id, power_on=body.power_on, operator=who)

    return router
