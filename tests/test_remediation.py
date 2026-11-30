import copy
import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlmodel import Session, select

from lighthouse.config import get_settings
from lighthouse.models import (
    Cve, Host, Job, JobStatus, MaintenanceWindow, Remediation, RemediationEvent, RemediationItem, UpdatePolicy,
    UpdateWebhook, utcnow,
)
from lighthouse.services import crypto, mail
from lighthouse.services.remediation import notify, planner, webhook as wh
from lighthouse.services.remediation.windows import WindowError, next_window, parse_slots
from test_cve import debian_record, feeds, run_worker, start_sync  # noqa: F401  (fixture)

CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
CSRF = {"X-Requested-With": "lighthouse"}

# --------------------------------------------------------------------------- pure functions


def window(slots, tz="Europe/Vienna"):
    return MaintenanceWindow(name="w", timezone=tz, slots=json.dumps(slots))


def test_window_across_midnight():
    w = window([{"days": [1], "start": "22:00", "end": "02:00"}])  # Tuesday night
    monday = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
    assert next_window(w, monday) == (datetime(2026, 12, 1, 21, 0, tzinfo=UTC), datetime(2026, 12, 2, 1, 0, tzinfo=UTC))
    inside = datetime(2026, 12, 1, 23, 30, tzinfo=UTC)  # Wed 00:30 local
    assert next_window(w, inside) == (inside, datetime(2026, 12, 2, 1, 0, tzinfo=UTC))
    # without a window: right away, no end
    assert next_window(None, monday) == (monday, None)


def test_window_daylight_saving_and_overlap():
    w = window([{"days": [6], "start": "01:00", "end": "05:00"}])  # Sunday, DST starts 2027-03-28 02:00
    start, end = next_window(w, datetime(2027, 3, 27, 12, 0, tzinfo=UTC))
    assert start == datetime(2027, 3, 28, 0, 0, tzinfo=UTC)  # 01:00 CET
    assert end == datetime(2027, 3, 28, 3, 0, tzinfo=UTC)  # 05:00 CEST: only 3 hours
    # overlapping slots are merged
    w = window([{"days": [0], "start": "20:00", "end": "23:00"}, {"days": [0], "start": "22:00", "end": "01:00"}])
    start, end = next_window(w, datetime(2026, 11, 30, 12, 0, tzinfo=UTC))
    assert end - start == timedelta(hours=5)


@pytest.mark.parametrize("slots", [
    [{"days": [], "start": "22:00", "end": "23:00"}],
    [{"days": [7], "start": "22:00", "end": "23:00"}],
    [{"days": [1], "start": "24:00", "end": "23:00"}],
    [{"days": [1], "start": "22:00", "end": "22:00"}],
])
def test_invalid_slots(slots):
    with pytest.raises(WindowError):
        parse_slots(slots)


def test_template_rendering():
    context = wh.sample_context([{"name": "project_id", "default": "a/b"}])
    hook = UpdateWebhook(
        name="t", method="POST", url="https://gitlab.test/api/v4/projects/{{ vars.project_id }}/trigger/pipeline",
        headers=json.dumps([{"name": "X-Target", "value": "{{target.name}}", "secret": False}]), body_type="json",
        body=json.dumps({"packages": "{{ packages }}", "text": "Update {{ packages }} on {{host.fqdn}}",
                         "kev": "{{kev}}", "nested": {"{{host.hostname}}": ["{{cves}}"]}}),
    )
    req = wh.render(hook, context)
    assert req.url == "https://gitlab.test/api/v4/projects/a%2Fb/trigger/pipeline"
    assert req.headers["X-Target"] == "web01" and req.headers["Content-Type"] == "application/json"
    assert json.loads(req.content) == {"packages": ["libssl3", "openssl"], "text": "Update libssl3 openssl on "
                                       "web01.example.org", "kev": False, "nested": {"web01": [["CVE-2024-6119"]]}}
    # a value cannot break out of its JSON string
    context["host"]["fqdn"] = 'x", "evil": "1'
    assert "evil" not in json.loads(wh.render(hook, context).content)
    hook.body_type = "form"
    hook.body = json.dumps({"token": "t", "ref": "main", "variables": {"PKGS": "{{packages}}"}})
    assert wh.render(hook, context).content == b"token=t&ref=main&variables%5BPKGS%5D=libssl3+openssl"
    # filters: GitLab wants strings as variable values
    hook.body_type = "json"
    hook.body = json.dumps({"a": "{{ packages | join }}", "b": "{{packages|csv}}", "c": "{{ cves | json }}",
                            "d": "{{ items | lines }}", "e": "{{ test | text }}", "f": "{{ container.name }}"})
    context["container"] = None  # a host, not a container: empty, not an error
    body = json.loads(wh.render(hook, context).content)
    assert body["a"] == "libssl3 openssl" and body["b"] == "libssl3,openssl" and body["c"] == '["CVE-2024-6119"]'
    assert body["e"] == "false" and body["f"] is None
    with pytest.raises(wh.TemplateError):
        wh.render(UpdateWebhook(name="t", url="https://x/", body='{"a": "{{ cves | upper }}"}'), context)
    for url, body in (("https://x/{{ nope }}", "{}"), ("https://x/", '{"a": "{{ vars.missing }}"}'),
                      ("https://x/", "{not json"), ("ftp://x/", "{}")):
        with pytest.raises(wh.TemplateError):
            wh.render(UpdateWebhook(name="t", url=url, body=body), context)


def test_severity_threshold():
    item = RemediationItem(remediation_id=1, cve_id="C", package="p", manager="dpkg", installed_version="1",
                           fixed_version="2", severity="high", kev=True)
    assert not notify.matches(item, "critical")
    assert notify.matches(item, "critical_kev")
    assert notify.matches(item, "high")
    item.kev, item.severity = False, "medium"
    assert not any(notify.matches(item, t) for t in notify.THRESHOLDS)


def test_secrets_are_encrypted(tmp_path, monkeypatch):
    monkeypatch.setenv("LIGHTHOUSE_SECRET_KEY_FILE", str(tmp_path / "key"))
    get_settings.cache_clear()
    value = crypto.encrypt("glptt-geheim")
    assert value.startswith("enc:v1:") and "geheim" not in value
    assert crypto.decrypt(value) == "glptt-geheim"
    assert (tmp_path / "key").stat().st_mode & 0o777 == 0o600
    get_settings.cache_clear()


# --------------------------------------------------------------------------- setup


class Pipeline:
    """Fake GitLab: records the webhook calls."""

    def __init__(self):
        self.calls: list[httpx.Request] = []
        self.status = 201

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        return httpx.Response(self.status, json={"id": 4711, "web_url": "https://gitlab.test/p/-/pipelines/4711"})

    def body(self, i=-1) -> dict:
        return json.loads(self.calls[i].content)


@pytest.fixture
def env(client, engine, admin, feeds, agent_headers, report, monkeypatch, tmp_path):  # noqa: F811
    """web01 with findings: nginx (critical, fix 1.22.1-9+deb12u1), openssl (medium), curl (no fix)."""
    monkeypatch.setenv("LIGHTHOUSE_SECRET_KEY_FILE", str(tmp_path / "secret.key"))
    monkeypatch.setenv("LIGHTHOUSE_PUBLIC_URL", "https://lighthouse.test")
    get_settings.cache_clear()
    feeds.add("Debian", debian_record("DEBIAN-CVE-2099-0010", "nginx", fixed="1.22.1-9+deb12u1",
                                      urgency="not yet assigned",
                                      severity=[{"type": "CVSS_V3", "score": CRITICAL}]))
    pipeline = Pipeline()
    monkeypatch.setattr(wh, "transport", httpx.MockTransport(pipeline.handler))
    monkeypatch.setattr(wh, "RETRY_DELAYS", (0, 0))
    sent = []
    monkeypatch.setattr(mail, "deliver", sent.append)

    report["duration_ms"] = 0
    host_id = client.post("/api/v1/agent/scan", json=report, headers=agent_headers).json()["host_id"]
    start_sync(engine)
    run_worker(engine)
    with Session(engine) as s:
        app_id = s.exec(select(Host.id).where(Host.container_name == "app")).one()

    r = client.post("/api/v1/update-webhooks", headers=admin, json={
        "name": "GitLab Patch-Pipeline",
        "url": "https://gitlab.test/api/v4/projects/{{ vars.project_id }}/trigger/pipeline",
        "headers": [{"name": "PRIVATE-TOKEN", "value": "glpat-zentral", "secret": True}],
        "body": json.dumps({"token": "{{ vars.trigger_token }}", "ref": "main", "variables": {
            "LH_TARGET": "{{ target.name }}", "LH_PACKAGES": "{{ packages }}", "LH_CVES": "{{ cves }}",
            "LH_CALLBACK_URL": "{{ callback.url }}", "LH_CALLBACK_TOKEN": "{{ callback.token }}"}}),
        "variables": [{"name": "project_id", "label": "Projekt-ID", "required": True},
                      {"name": "trigger_token", "label": "Trigger-Token", "secret": True, "required": True}],
    })
    assert r.status_code == 201, r.text
    client.put("/api/v1/notifications", headers=admin,
               json={"recipients": ["security@example.org"], "planned_threshold": "critical_kev"})

    class Env:
        pass

    e = Env()
    e.client, e.engine, e.admin, e.headers, e.report = client, engine, admin, agent_headers, report
    e.host_id, e.app_id, e.webhook_id, e.pipeline, e.mails, e.feeds = host_id, app_id, r.json()["id"], pipeline, sent, feeds
    yield e
    get_settings.cache_clear()


def set_policy(e, host_id=None, **kw):
    body = {"mode": "auto", "webhook_id": e.webhook_id, "min_severity": "high",
            "variables": {"project_id": "42", "trigger_token": "glptt-geheim"}, **kw}
    r = e.client.put(f"/api/v1/hosts/{host_id or e.host_id}/update-policy", json=body, headers=e.admin)
    assert r.status_code == 200, r.text
    return r.json()


def runs(e, host_id=None):
    with Session(e.engine) as s:
        return s.exec(select(Remediation).where(Remediation.host_id == (host_id or e.host_id))
                      .order_by(Remediation.id)).all()


def time_passes(e, seconds=5):
    """Move the runs' timestamps back: the next scan clearly comes after trigger/callback
    (timestamps have second precision, tests are faster than that)."""
    with Session(e.engine) as s:
        for rem in s.exec(select(Remediation)):
            for field in ("created_at", "planned_for", "triggered_at", "callback_at", "scan_requested_at"):
                if getattr(rem, field) is not None:
                    setattr(rem, field, getattr(rem, field) - timedelta(seconds=seconds))
            s.add(rem)
        for host in s.exec(select(Host).where(Host.scan_requested_at.is_not(None))):
            host.scan_requested_at -= timedelta(seconds=seconds)
            s.add(host)
        s.commit()


def scan(e, nginx=None, openssl=None, report=None):
    time_passes(e)
    rep = copy.deepcopy(report or e.report)
    for p in rep["packages"]:
        if nginx and p["name"] == "nginx":
            p["version"] = nginx
        if openssl and p["source_name"] == "openssl":
            p["version"] = p["source_version"] = openssl
    r = e.client.post("/api/v1/agent/scan", json=rep, headers=e.headers)
    assert r.status_code == 200, r.text


def poll(e) -> bool:
    return e.client.get("/api/v1/agent/poll", headers=e.headers).json()["scan"]


def future_window(e, hours=3):
    """A daily window that starts in ``hours`` hours (Vienna time)."""
    from zoneinfo import ZoneInfo

    start = (datetime.now(UTC) + timedelta(hours=hours)).astimezone(ZoneInfo("Europe/Vienna"))
    end = start + timedelta(hours=1)
    r = e.client.post("/api/v1/maintenance-windows", headers=e.admin, json={
        "name": f"Fenster {hours}", "timezone": "Europe/Vienna",
        "slots": [{"days": list(range(7)), "start": start.strftime("%H:%M"), "end": end.strftime("%H:%M")}]})
    assert r.status_code == 201, r.text
    assert len(r.json()["upcoming"]) == 5
    return r.json()["id"]


# --------------------------------------------------------------------------- flows


def test_auto_update_with_callback_and_verification(env):
    e = env
    policy = set_policy(e)
    assert policy["eligible"] == 1 and policy["fixable"] == 2  # nginx critical; openssl medium is below "high"
    [rem] = runs(e)
    assert rem.status == "scheduled" and rem.reason == "auto"

    # mail went out right away: critical CVE, planned time
    assert [m["To"] for m in e.mails] == []  # queued, sent by the worker
    run_worker(e.engine)
    [msg] = e.mails
    assert msg["To"] == "security@example.org"
    assert msg["Subject"].startswith("[Lighthouse] Update geplant: web01 – 1 kritische CVE, ")
    text = msg.get_body(("plain",)).get_content()
    assert "CVE-2099-0010" in text and "1.22.1-9 → 1.22.1-9+deb12u1" in text
    assert f"https://lighthouse.test/#/updates/{rem.id}" in text

    # the worker sent the webhook
    [call] = e.pipeline.calls
    assert str(call.url) == "https://gitlab.test/api/v4/projects/42/trigger/pipeline"
    assert call.headers["PRIVATE-TOKEN"] == "glpat-zentral"
    body = e.pipeline.body()
    assert body["token"] == "glptt-geheim" and body["variables"]["LH_PACKAGES"] == ["nginx"]
    assert body["variables"]["LH_CVES"] == ["CVE-2099-0010"] and body["variables"]["LH_TARGET"] == "web01"
    callback_url = body["variables"]["LH_CALLBACK_URL"]
    token = body["variables"]["LH_CALLBACK_TOKEN"]
    assert callback_url == f"https://lighthouse.test/api/v1/remediations/{rem.id}/callback"
    detail = e.client.get(f"/api/v1/remediations/{rem.id}", headers=e.admin).json()
    assert detail["status"] == "running" and detail["http_status"] == 201
    assert "glptt-geheim" not in detail["request_excerpt"] and "glpat-zentral" not in detail["request_excerpt"]
    assert token not in detail["request_excerpt"]

    # findings show the run
    rows = e.client.get(f"/api/v1/hosts/{e.host_id}/vulns", headers=e.admin).json()
    assert next(r for r in rows if r["cve_id"] == "CVE-2099-0010")["remediation"]["status"] == "running"

    # callback: wrong token, then the pipeline reports success -> scan requested
    path = f"/api/v1/remediations/{rem.id}/callback"
    assert e.client.post(path, json={"status": "success"}, headers={"Authorization": "Bearer lhr_falsch"}).status_code == 401
    assert e.client.post(path, json={"status": "success"}).status_code == 401
    assert not poll(e)
    r = e.client.post(path, json={"status": "success", "url": "https://gitlab.test/p/-/pipelines/4711"},
                      headers={"Authorization": f"Bearer {token}"})
    assert r.json() == {"id": rem.id, "status": "verifying"}
    assert poll(e)

    # the agent scans: nginx updated -> verified, request fulfilled
    scan(e, nginx="1.22.1-9+deb12u1")
    assert not poll(e)
    run_worker(e.engine)
    detail = e.client.get(f"/api/v1/remediations/{rem.id}", headers=e.admin).json()
    assert detail["status"] == "verified", detail["events"]
    assert detail["item_list"][0]["state"] == "fixed"
    assert detail["external_url"] == "https://gitlab.test/p/-/pipelines/4711"
    kinds = [ev["kind"] for ev in detail["events"]]
    assert kinds == ["planned", "triggering", "triggered", "callback", "scan_requested", "verified"]
    # a used token is worthless
    assert e.client.post(path, json={"status": "success"}, headers={"Authorization": f"Bearer {token}"}).status_code == 409
    assert len(e.pipeline.calls) == 1 and len(runs(e)) == 1


def test_manual_update_makes_planned_run_obsolete(env):
    e = env
    set_policy(e, window_id=future_window(e, hours=3))
    [rem] = runs(e)
    assert rem.status == "scheduled" and rem.planned_for > utcnow() + timedelta(hours=2)
    with Session(e.engine) as s:
        jobs = {j.kind: j for j in s.exec(select(Job).where(Job.dedup_key.like(f"remediation.%:{rem.id}")))}
    assert set(jobs) == {"remediation.trigger", "remediation.prescan"}
    assert abs(jobs["remediation.trigger"].run_after.replace(tzinfo=UTC) - rem.planned_for.replace(tzinfo=UTC)) \
        < timedelta(seconds=2)
    run_worker(e.engine)  # sends the mail; the trigger is not due
    assert "Update geplant" in e.mails[0]["Subject"] and not e.pipeline.calls

    # someone updates by hand; the next scan shows it
    scan(e, nginx="1.22.1-9+deb12u1")
    run_worker(e.engine)
    [rem] = runs(e)
    assert rem.status == "obsolete"
    with Session(e.engine) as s:
        assert not s.exec(select(Job).where(Job.kind == "remediation.trigger", Job.status == JobStatus.QUEUED)).all()
        planner.trigger(s, rem.id)  # even if the job ran: nothing is sent
    assert not e.pipeline.calls


def test_approval_mode(env, make_viewer):
    e = env
    set_policy(e, mode="approval")
    [rem] = runs(e)
    assert rem.status == "pending_approval"
    run_worker(e.engine)
    assert not e.pipeline.calls
    assert e.mails[0]["Subject"].endswith("(Freigabe nötig)")
    assert e.client.get("/api/v1/remediations/summary", headers=e.admin).json()["pending_approval"] == 1
    assert make_viewer.post(f"/api/v1/remediations/{rem.id}/approve", headers=CSRF).status_code == 403
    r = e.client.post(f"/api/v1/remediations/{rem.id}/approve", headers=e.admin)
    assert r.json()["status"] == "scheduled" and r.json()["approved_by"] == "api-token"
    run_worker(e.engine)
    assert len(e.pipeline.calls) == 1 and len(e.mails) == 1  # no second mail


def test_off_mode_and_manual_start(env):
    e = env
    set_policy(e, mode="off")
    assert runs(e) == []
    r = e.client.post(f"/api/v1/hosts/{e.host_id}/remediations", json={"when": "now"}, headers=e.admin)
    assert r.status_code == 201, r.text
    assert {i["cve_id"] for i in r.json()["item_list"]} == {"CVE-2099-0010", "CVE-2024-6119"}  # all with a fix
    run_worker(e.engine)
    assert sorted(e.pipeline.body()["variables"]["LH_PACKAGES"]) == ["libssl3", "nginx", "openssl"]


def test_failed_webhook_is_not_replanned_automatically(env):
    e = env
    e.pipeline.status = 500
    set_policy(e)
    run_worker(e.engine)
    [rem] = runs(e)
    assert rem.status == "failed" and "HTTP 500" in rem.error
    assert len(e.pipeline.calls) == 3  # retried
    with Session(e.engine) as s:
        planner.sweep(s)
    assert len(runs(e)) == 1
    # ... but the admin can retry
    e.pipeline.status = 201
    r = e.client.post(f"/api/v1/remediations/{rem.id}/retry", json={"when": "now"}, headers=e.admin)
    assert r.status_code == 200 and r.json()["id"] != rem.id
    run_worker(e.engine)
    assert len(e.pipeline.calls) == 4


def test_pipeline_reports_failure(env):
    e = env
    set_policy(e)
    run_worker(e.engine)
    [rem] = runs(e)
    token = e.pipeline.body()["variables"]["LH_CALLBACK_TOKEN"]
    r = e.client.post(f"/api/v1/remediations/{rem.id}/callback", json={"status": "failed", "message": "apt: 404"},
                      headers={"Authorization": f"Bearer {token}"})
    assert r.json()["status"] == "failed"
    assert runs(e)[0].error == "Pipeline meldet Fehler: apt: 404"


def test_partial_and_without_callback(env):
    e = env
    hook = e.client.get(f"/api/v1/update-webhooks/{e.webhook_id}", headers=e.admin).json()
    hook.update(use_callback=False, settle_minutes=0)
    hook["headers"] = [{"name": "PRIVATE-TOKEN", "value": None, "secret": True}]  # keep the stored value
    assert e.client.put(f"/api/v1/update-webhooks/{e.webhook_id}", json=hook, headers=e.admin).status_code == 200
    set_policy(e, min_severity="medium")  # nginx + openssl
    run_worker(e.engine)  # trigger -> verifying, rescan due at once -> scan requested
    [rem] = runs(e)
    assert rem.status == "verifying" and e.pipeline.calls[0].headers["PRIVATE-TOKEN"] == "glpat-zentral"
    assert poll(e)
    scan(e, nginx="1.22.1-9+deb12u1")  # only nginx was updated
    run_worker(e.engine)
    [rem] = runs(e)
    assert rem.status == "partial"
    with Session(e.engine) as s:
        states = {i.cve_id: i.state for i in s.exec(select(RemediationItem))}
    assert states == {"CVE-2099-0010": "fixed", "CVE-2024-6119": "not_fixed"}
    # openssl failed with this fix version: not planned again automatically
    with Session(e.engine) as s:
        planner.sweep(s)
    assert len(runs(e)) == 1


def test_deadline_without_scan(env):
    e = env
    set_policy(e)
    run_worker(e.engine)
    [rem] = runs(e)
    with Session(e.engine) as s:
        r = s.get(Remediation, rem.id)
        r.deadline_at = utcnow() - timedelta(minutes=1)
        s.add(r)
        s.commit()
        planner.deadline(s, rem.id)
        r = s.get(Remediation, rem.id)
        assert r.status == "failed" and r.error.startswith("Keine Rückmeldung der Pipeline")


def test_missed_window_is_moved(env):
    e = env
    set_policy(e, window_id=future_window(e, hours=5))
    [rem] = runs(e)
    with Session(e.engine) as s:
        r = s.get(Remediation, rem.id)
        r.planned_for, r.window_end = utcnow() - timedelta(hours=2), utcnow() - timedelta(hours=1)
        s.add(r)
        s.commit()
        planner.trigger(s, rem.id)
        r = s.get(Remediation, rem.id)
        assert r.status == "scheduled" and r.planned_for.replace(tzinfo=UTC) > utcnow() + timedelta(hours=4)
        assert "verpasst" in s.exec(select(RemediationEvent).where(RemediationEvent.kind == "moved")).one().message
    assert not e.pipeline.calls
    run_worker(e.engine)
    assert [m["Subject"].split(":")[0] for m in e.mails] == ["[Lighthouse] Update geplant",
                                                            "[Lighthouse] Update verschoben"]


def test_kev_outside_window_and_new_items_are_added(env):
    e = env
    set_policy(e, window_id=future_window(e, hours=4), kev_outside_window=True)
    [rem] = runs(e)
    assert rem.planned_for > utcnow() + timedelta(hours=3)
    with Session(e.engine) as s:
        cve = s.get(Cve, "CVE-2024-6119")
        cve.kev = True  # openssl (medium) is now actively exploited
        s.add(cve)
        s.commit()
    scan(e)
    run_worker(e.engine)
    [rem] = runs(e)  # same run, openssl added and moved forward
    assert len(e.pipeline.calls) == 1
    assert sorted(e.pipeline.body()["variables"]["LH_CVES"]) == ["CVE-2024-6119", "CVE-2099-0010"]
    # two mails: nginx (critical) when planned, openssl (KEV) when added
    assert len(e.mails) == 2 and "CVE-2024-6119" in e.mails[1].get_body(("plain",)).get_content()


def test_container_target(env):
    e = env
    hook = e.client.post("/api/v1/update-webhooks", headers=e.admin, json={
        "name": "Compose", "url": "https://deploy.test/hooks/{{ container.name }}", "use_callback": False,
        "settle_minutes": 0, "body": '{"image": "{{ container.image }}", "host": "{{ host.fqdn }}"}'}).json()
    set_policy(e, host_id=e.app_id, mode="off", webhook_id=hook["id"], variables={})
    r = e.client.post(f"/api/v1/hosts/{e.app_id}/remediations", json={"when": "now"}, headers=e.admin)
    assert r.json()["target"] == "web01/app"
    run_worker(e.engine)
    call = e.pipeline.calls[-1]
    assert str(call.url) == "https://deploy.test/hooks/app"
    assert json.loads(call.content) == {"image": "registry/app:1.4", "host": "web01.example.org"}
    assert poll(e)  # the scan is requested from the machine the container runs on
    with Session(e.engine) as s:
        assert s.get(Host, e.host_id).scan_request_reason.startswith("Prüfung von Update")
    policy = e.client.get(f"/api/v1/hosts/{e.app_id}/update-policy", headers=e.admin).json()
    assert policy["agent_host_id"] == e.host_id and len(policy["active"]) == 1


def test_container_disappears(env):
    e = env
    hook_id = e.webhook_id
    set_policy(e, host_id=e.app_id, mode="off", webhook_id=hook_id)
    e.client.post(f"/api/v1/hosts/{e.app_id}/remediations", json={"when": "window"}, headers=e.admin)
    rep = copy.deepcopy(e.report)
    rep["containers"] = [c for c in rep["containers"] if c["name"] != "app"]
    scan(e, report=rep)
    with Session(e.engine) as s:
        planner.sweep(s)
    assert runs(e, e.app_id)[0].status == "cancelled"


# --------------------------------------------------------------------------- API details


@pytest.fixture
def make_viewer(client, engine):
    from lighthouse.models import User
    from lighthouse.services import auth

    with Session(engine) as s:
        s.add(User(username="leser", role="viewer", password_hash=auth.hash_password("leser-passwort")))
        s.commit()
    viewer = client.__class__(client.app)
    viewer.post("/api/v1/auth/login", json={"username": "leser", "password": "leser-passwort"}, headers=CSRF)
    return viewer


def test_webhook_secrets_validation_and_preview(env, make_viewer):
    e = env
    with Session(e.engine) as s:
        stored = s.get(UpdateWebhook, e.webhook_id)
        assert "glpat-zentral" not in stored.headers and crypto.is_encrypted(json.loads(stored.headers)[0]["value"])
    hook = e.client.get(f"/api/v1/update-webhooks/{e.webhook_id}", headers=e.admin).json()
    assert hook["headers"] == [{"name": "PRIVATE-TOKEN", "value": None, "secret": True, "has_value": True}]
    assert make_viewer.get("/api/v1/update-webhooks").json()[0]["headers"][0]["value"] is None

    set_policy(e, mode="off")
    with Session(e.engine) as s:
        assert "glptt-geheim" not in s.get(UpdatePolicy, e.host_id).variables
    policy = e.client.get(f"/api/v1/hosts/{e.host_id}/update-policy", headers=e.admin).json()
    assert policy["variables"] == {"project_id": "42", "trigger_token": None}
    assert policy["secret_set"] == ["trigger_token"]

    preview = e.client.post(f"/api/v1/update-webhooks/{e.webhook_id}/preview", json={"host_id": e.host_id},
                            headers=e.admin).json()
    assert preview["error"] is None
    assert "projects/42/trigger" in preview["request"] and "glptt-geheim" not in preview["request"]
    assert "glpat-zentral" not in preview["request"] and crypto.MASK in preview["request"]

    bad = {**hook, "body": '{"x": "{{ vars.unknown }}"}'}
    bad["headers"] = []
    r = e.client.put(f"/api/v1/update-webhooks/{e.webhook_id}", json=bad, headers=e.admin)
    assert r.status_code == 400 and "vars.unknown" in r.json()["detail"]
    assert make_viewer.post("/api/v1/update-webhooks", json=hook, headers=CSRF).status_code == 403
    # required variable missing
    r = e.client.put(f"/api/v1/hosts/{e.app_id}/update-policy", headers=e.admin,
                     json={"mode": "auto", "webhook_id": e.webhook_id, "variables": {"project_id": "1"}})
    assert r.status_code == 400 and "Trigger-Token" in r.json()["detail"]
    # in use: cannot be deleted
    assert e.client.delete(f"/api/v1/update-webhooks/{e.webhook_id}", headers=e.admin).status_code == 409


def test_notification_settings(env):
    e = env
    r = e.client.put("/api/v1/notifications", headers=e.admin, json={"recipients": ["kein-mail"]})
    assert r.status_code == 400
    r = e.client.put("/api/v1/notifications", headers=e.admin,
                     json={"recipients": ["a@example.org", " A@example.org ", "b@example.org"],
                           "planned_threshold": "high"})
    assert r.json()["recipients"] == ["a@example.org", "b@example.org"]
    assert e.client.post("/api/v1/notifications/test", headers=e.admin).json() == {
        "sent_to": ["a@example.org", "b@example.org"]}
    assert e.mails[-1]["Subject"] == "[Lighthouse] Testnachricht"


def test_notifications_off_without_recipients(env):
    e = env
    e.client.put("/api/v1/notifications", headers=e.admin, json={"recipients": []})
    set_policy(e)
    with Session(e.engine) as s:
        assert not s.exec(select(Job).where(Job.kind == "mail.send")).all()
        assert all(i.notified_at is not None for i in s.exec(select(RemediationItem)))


def test_request_scan_and_poll(env, make_viewer):
    e = env
    assert not poll(e)
    assert make_viewer.post(f"/api/v1/hosts/{e.host_id}/request-scan", headers=CSRF).status_code == 403
    assert e.client.post(f"/api/v1/hosts/{e.app_id}/request-scan", headers=e.admin).json()["host_id"] == e.host_id
    assert poll(e)
    scan(e)
    assert not poll(e)
