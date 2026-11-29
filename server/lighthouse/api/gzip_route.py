"""APIRoute that transparently accepts gzip-compressed request bodies (Content-Encoding: gzip)."""

import zlib
from collections.abc import Callable

from fastapi import HTTPException, Request, Response
from fastapi.routing import APIRoute

from ..config import get_settings


class GzipRequest(Request):
    async def body(self) -> bytes:
        if not hasattr(self, "_body"):
            body = await super().body()
            if "gzip" in self.headers.getlist("Content-Encoding"):
                limit = get_settings().max_body_bytes
                d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                try:
                    body = d.decompress(body, limit + 1)
                except zlib.error as exc:
                    raise HTTPException(400, f"Invalid gzip body: {exc}") from exc
                if len(body) > limit or d.unconsumed_tail:
                    raise HTTPException(413, "Request body too large")
            self._body = body
        return self._body


class GzipRoute(APIRoute):
    def get_route_handler(self) -> Callable:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            return await original(GzipRequest(request.scope, request.receive))

        return handler
