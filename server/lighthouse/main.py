from fastapi import FastAPI
from fastapi.middleware.gzip import GZipMiddleware

from . import models  # noqa: F401  (registers tables)
from .api import agent, hosts, inventory

app = FastAPI(
    title="Lighthouse",
    version="0.1.0",
    description="Inventory of hosts, containers, packages, services, network and their history.",
    # Highlighting large responses (thousands of packages) freezes Swagger UI in the browser.
    swagger_ui_parameters={"syntaxHighlight": False},
)
# Package lists are ~300 bytes per row as JSON and compress about 10x.
app.add_middleware(GZipMiddleware, minimum_size=1024)
app.include_router(agent.router)
app.include_router(hosts.router)
app.include_router(inventory.router)


@app.get("/health", tags=["meta"])
def health() -> dict[str, str]:
    return {"status": "ok"}
