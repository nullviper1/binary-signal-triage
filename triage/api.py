"""Loopback service. Access is scoped to one request, including its format and bytes."""

from __future__ import annotations

import os
import re
import sqlite3
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Self

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import Field, model_validator
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from .engine import LIMIT, Decision, Kind, Strict, decide
from .store import Denied, Scope, Store, subject
from .worker import inspect

Principal = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{3,48}$")]


class Identity(Strict):
    principal: Principal


class Exchange(Identity):
    nonce: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    signature: str = Field(pattern=r"^[A-Za-z0-9+/]{86}==$")
    scope: Scope
    target: str = Field(max_length=64)

    @model_validator(mode="after")
    def valid(self) -> Self:
        if not re.fullmatch(
            {"inspect": "[0-9a-f]{64}", "revoke": "[A-Za-z0-9_-]{3,48}", "audit": "latest"}[
                self.scope
            ],
            self.target,
        ):
            raise ValueError("invalid target")
        return self


def bearer(request: Request) -> str:
    values = request.headers.getlist("authorization")
    if len(values) != 1 or not re.fullmatch("Bearer [a-zA-Z0-9_-]{43}", values[0]):
        raise Denied
    return values[0][7:]


def app_for(store: Store) -> FastAPI:
    api = FastAPI(title="Binary Signal Triage", version="0.1.0", docs_url=None, redoc_url=None)

    @api.middleware("http")
    async def bounded(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.method == "POST":
            length = request.headers.get("content-length", "")
            if not re.fullmatch(r"[0-9]{1,9}", length) or request.headers.get(
                "transfer-encoding"
            ):
                return Response(status_code=411)
            if int(length) > (LIMIT if request.url.path == "/v1/inspect" else 2048):
                return Response(status_code=413)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @api.exception_handler(Denied)
    async def denied(request: Request, exc: Denied) -> JSONResponse:
        return JSONResponse({"detail": "access denied"}, status_code=403)

    @api.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse({"detail": "invalid request"}, status_code=422)

    @api.exception_handler(sqlite3.Error)
    async def unavailable(request: Request, exc: sqlite3.Error) -> JSONResponse:
        return JSONResponse({"detail": "audit unavailable"}, status_code=503)

    @api.get("/healthz")
    def health() -> dict[str, str]:
        with store.transaction() as db:
            db.execute("SELECT seq FROM audit LIMIT 1")
        return {"status": "ready"}

    @api.post("/v1/challenges")
    def challenge(body: Identity) -> dict[str, str]:
        return {"nonce": store.challenge(body.principal)}

    @api.post("/v1/grants")
    def grant(body: Exchange) -> dict[str, str]:
        return {
            "token": store.exchange(
                body.principal, body.nonce, body.scope, body.target, body.signature
            )
        }

    @api.post("/v1/inspect")
    async def analyze(request: Request, kind: Kind = "unknown") -> Decision:
        token = bearer(request)
        if request.headers.get("content-type") != "application/octet-stream":
            raise HTTPException(415)
        data = bytearray()
        async for chunk in request.stream():
            if len(data) + len(chunk) > LIMIT:
                raise HTTPException(413)
            data.extend(chunk)
        raw = bytes(data)
        user = await run_in_threadpool(store.authorize, token, "inspect", subject(kind, raw))
        result = decide(await run_in_threadpool(inspect, raw, kind))
        await run_in_threadpool(store.record, user, result.route)
        return result

    @api.post("/v1/revoke")
    def revoke(body: Identity, request: Request) -> dict[str, bool]:
        store.authorize(bearer(request), "revoke", body.principal)
        return {"revoked": True}

    @api.get("/v1/audit")
    def audit(request: Request) -> list[dict[str, object]]:
        store.authorize(bearer(request), "audit", "latest")
        return store.events()

    return api


def factory() -> FastAPI:
    return app_for(Store(Path(os.environ["BST_DB"])))
