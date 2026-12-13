"""Mount with a LudusLab dependency and the application's operator dependency."""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, SecretStr, StrictBool

from ..lab_ludus import LabError, LudusLab, probe_cert


class Connection(BaseModel):
    base_url: str
    user_id: str = ""
    cert_sha256: str
    api_key: SecretStr | None = None


class Probe(BaseModel):
    base_url: str


class Snapshot(BaseModel):
    name: str


class Testing(BaseModel):
    enabled: StrictBool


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


def build_lab_router(get_service, require_operator) -> APIRouter:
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
        return await lab.create_snapshot(body.name)

    @router.post("/snapshots/revert")
    async def revert(body: Snapshot, lab: LudusLab = service):
        return await lab.revert_snapshot(body.name)

    @router.post("/testing")
    async def testing(body: Testing, lab: LudusLab = service):
        return await lab.set_testing(body.enabled)

    return router
