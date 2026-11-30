from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import models  # noqa: F401  (registers tables)
from .api import agent, auth, devices, enrollment, hosts, inventory, jobs, overview, remediation, users, vulns

WEB_DIR = Path(__file__).parent / "web"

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
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(enrollment.router)
app.include_router(vulns.router)
app.include_router(jobs.router)
app.include_router(devices.router)
app.include_router(remediation.router)
app.include_router(remediation.callback_router)
app.include_router(hosts.router)
app.include_router(inventory.router)
app.include_router(overview.router)


class WebFiles(StaticFiles):
    """Static web interface. Browsers revalidate every file (ETag -> 304), so updates show up at once."""

    def file_response(self, *args, **kwargs):
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "no-cache"
        return response


# The web interface contains no data; it calls the API with the admin token entered at login.
app.mount("/ui", WebFiles(directory=WEB_DIR, html=True), name="ui")


@app.get("/", include_in_schema=False)
def index() -> RedirectResponse:
    return RedirectResponse("/ui/")


@app.get("/health", tags=["meta"])
def health() -> dict[str, str]:
    return {"status": "ok"}
