"""TAXII 2.1 server, read-only, over the index (needs the ``taxii`` extra).

One API root with one collection: every object the high side holds, from all streams, with
the allow list applied. Writing is not offered; the routes answer GET only, and anything else
is refused with a TAXII error.
"""

import json
import uuid
from collections.abc import Sequence
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.responses import Response
from starlette.exceptions import HTTPException

from crossfeed.high.allowlist import AllowList
from crossfeed.high.taxii.config import Authenticator, TaxiiConfig
from crossfeed.high.taxii.index import IndexReader, Page, parse_taxii_time, taxii_time
from crossfeed.stix.normalize import NAMESPACE

TAXII = "application/taxii+json;version=2.1"
STIX = "application/stix+json;version=2.1"
COLLECTION_ID = str(uuid.uuid5(NAMESPACE, "collection:all"))
# Bounds what a single request can make the server look up.
MAX_MATCH_VALUES = 100


class TaxiiError(Exception):
    def __init__(self, status: int, title: str, description: str | None = None) -> None:
        super().__init__(title)
        self.status, self.title, self.description = status, title, description


def taxii_response(body: dict[str, Any] | bytes, headers: dict[str, str] | None = None):
    content = body if isinstance(body, bytes) else json.dumps(body).encode()
    return Response(content, media_type=TAXII, headers=headers)


def error_response(status: int, title: str, description: str | None = None, headers=None):
    body: dict[str, Any] = {"title": title, "http_status": str(status)}
    if description:
        body["description"] = description
    return Response(json.dumps(body).encode(), status, media_type=TAXII, headers=headers)


def accepts_taxii(accept: str | None) -> bool:
    if not accept:
        return True
    for part in accept.split(","):
        media, *parameters = (item.strip() for item in part.split(";"))
        media = media.lower()
        if media in ("*/*", "application/*"):
            return True
        if media == "application/taxii+json":
            values = dict(p.split("=", 1) for p in parameters if "=" in p)
            if values.get("version", "2.1").strip() == "2.1":
                return True
    return False


def values(request: Request, name: str) -> list[str]:
    """A filter's values: repeated parameters and comma-separated lists both count."""
    found = [v.strip() for raw in request.query_params.getlist(name) for v in raw.split(",")]
    found = [v for v in found if v]
    if len(found) > MAX_MATCH_VALUES:
        raise TaxiiError(400, f"too many values for {name}", f"at most {MAX_MATCH_VALUES}")
    return found


def timestamp(raw: str, name: str) -> int:
    try:
        return parse_taxii_time(raw)
    except ValueError:
        raise TaxiiError(400, f"{name} is not a timestamp", raw[:64]) from None


def create_app(config: TaxiiConfig, reader: IndexReader | None = None) -> FastAPI:
    if reader is None:
        allow_list = AllowList(config.allow_list) if config.allow_list else None
        reader = IndexReader(config.index, allow_list)
    authenticator = Authenticator(config.users, config.tokens)
    challenge = ", ".join(
        scheme
        for scheme, present in (
            (f'Basic realm="{config.title}"', config.users),
            (f'Bearer realm="{config.title}"', config.tokens),
        )
        if present
    )

    def guard(request: Request) -> str:
        principal = authenticator.principal(request.headers.get("authorization"))
        if principal is None:
            raise TaxiiError(401, "authentication required")
        if not accepts_taxii(request.headers.get("accept")):
            raise TaxiiError(406, "not acceptable", f"this server answers with {TAXII}")
        return principal

    app = FastAPI(title=config.title, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.reader = reader

    @app.exception_handler(TaxiiError)
    async def taxii_error(request: Request, error: TaxiiError):
        headers = {"WWW-Authenticate": challenge} if error.status == 401 else None
        return error_response(error.status, error.title, error.description, headers)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, error: HTTPException):
        return error_response(error.status_code, str(error.detail), None, error.headers)

    root = f"/{config.api_root}"
    collection_path = f"{root}/collections/{{collection_id}}"

    def collection() -> dict[str, Any]:
        return {
            "id": COLLECTION_ID,
            "title": "All streams",
            "description": "Union of every stream received, with the site's allow list applied",
            "can_read": True,
            "can_write": False,
            "media_types": [STIX],
        }

    def check_collection(collection_id: str) -> None:
        if collection_id != COLLECTION_ID:
            raise TaxiiError(404, "unknown collection")

    def query(request: Request, ids: Sequence[str] = (), versions_default=()) -> Page:
        parameters = request.query_params
        limit = config.page_size
        if "limit" in parameters:
            try:
                limit = int(parameters["limit"])
            except ValueError:
                raise TaxiiError(400, "limit is not a number") from None
            if limit < 1:
                raise TaxiiError(400, "limit must be positive")
        after = None
        if "next" in parameters:
            token = parameters["next"]
            if not token.isdigit() or len(token) > 20:
                raise TaxiiError(400, "next is not a token this server issued")
            after = int(token)
        added_after = None
        if "added_after" in parameters:
            added_after = timestamp(parameters["added_after"], "added_after")
        wanted = values(request, "match[version]") or list(versions_default)
        versions = []
        if not {"last", "first", "all"} & set(wanted):
            versions = [timestamp(v, "match[version]") for v in wanted]
        return request.app.state.reader.page(
            limit=min(limit, config.max_page_size),
            added_after=added_after,
            after=after,
            ids=list(ids) or values(request, "match[id]"),
            types=values(request, "match[type]"),
            versions=versions,
            spec_versions=values(request, "match[spec_version]"),
        )

    def page_headers(page: Page) -> dict[str, str]:
        if not page.entries:
            return {}
        return {
            "X-TAXII-Date-Added-First": taxii_time(page.entries[0].added),
            "X-TAXII-Date-Added-Last": taxii_time(page.entries[-1].added),
        }

    def envelope(page: Page) -> bytes:
        parts = [b'{"more":', b"true" if page.more else b"false"]
        if page.next is not None:
            parts += [b',"next":', json.dumps(page.next).encode()]
        if page.entries:
            parts += [b',"objects":[', b",".join(e.body.encode() for e in page.entries), b"]"]
        return b"".join([*parts, b"}"])

    def known(request: Request, object_id: str) -> bool:
        return bool(request.app.state.reader.page(limit=1, ids=[object_id]).entries)

    guarded = [Depends(guard)]

    @app.get("/taxii2/", dependencies=guarded)
    def discovery(request: Request):
        base = str(request.base_url)
        return taxii_response(
            {
                "title": config.title,
                "description": config.description,
                "default": f"{base}{config.api_root}/",
                "api_roots": [f"{base}{config.api_root}/"],
            }
        )

    @app.get(f"{root}/", dependencies=guarded)
    def api_root():
        # Read-only: there is no request body this server would accept.
        return taxii_response(
            {
                "title": config.title,
                "description": config.description,
                "versions": [TAXII],
                "max_content_length": 0,
            }
        )

    @app.get(f"{root}/collections/", dependencies=guarded)
    def collections():
        return taxii_response({"collections": [collection()]})

    @app.get(f"{collection_path}/", dependencies=guarded)
    def one_collection(collection_id: str):
        check_collection(collection_id)
        return taxii_response(collection())

    @app.get(f"{collection_path}/objects/", dependencies=guarded)
    def objects(collection_id: str, request: Request):
        check_collection(collection_id)
        page = query(request)
        return taxii_response(envelope(page), page_headers(page))

    @app.get(f"{collection_path}/objects/{{object_id}}/", dependencies=guarded)
    def one_object(collection_id: str, object_id: str, request: Request):
        check_collection(collection_id)
        page = query(request, ids=[object_id])
        if not page.entries and not known(request, object_id):
            raise TaxiiError(404, "unknown object")
        return taxii_response(envelope(page), page_headers(page))

    @app.get(f"{collection_path}/objects/{{object_id}}/versions/", dependencies=guarded)
    def versions(collection_id: str, object_id: str, request: Request):
        check_collection(collection_id)
        page = query(request, ids=[object_id], versions_default=["all"])
        if not page.entries and not known(request, object_id):
            raise TaxiiError(404, "unknown object")
        body: dict[str, Any] = {"more": page.more}
        if page.entries:
            body["versions"] = [entry.version for entry in page.entries]
        return taxii_response(body, page_headers(page))

    @app.get(f"{collection_path}/manifest/", dependencies=guarded)
    def manifest(collection_id: str, request: Request):
        check_collection(collection_id)
        page = query(request)
        body: dict[str, Any] = {"more": page.more}
        if page.next is not None:
            body["next"] = page.next
        if page.entries:
            body["objects"] = [
                {
                    "id": entry.id,
                    "date_added": taxii_time(entry.added),
                    "version": entry.version,
                    "media_type": STIX,
                }
                for entry in page.entries
            ]
        return taxii_response(body, page_headers(page))

    return app


def serve(config: TaxiiConfig) -> None:
    import uvicorn

    uvicorn.run(
        create_app(config),
        host=config.bind,
        port=config.port,
        ssl_certfile=None if config.tls_cert is None else str(config.tls_cert),
        ssl_keyfile=None if config.tls_key is None else str(config.tls_key),
        server_header=False,
        proxy_headers=False,
        log_level="info",
    )
