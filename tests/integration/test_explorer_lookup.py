"""Explorer DNS lookups against a disposable database initialized with the explorer migration and roles.

No DNS packet leaves these tests: the worker's transport and trace walker are in-process fakes.
"""
import csv
import io
import os
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import psycopg
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import make_conninfo

from apps.explorer_api import lookup, main, store, worker
from apps.explorer_api.lookups import EXPORT_COLUMNS
from global_dns_observatory.storage.postgres import admin
from global_dns_observatory.storage.postgres import database as db
from global_dns_observatory.storage.postgres.database import connect

CSRF = {"X-GDO-CSRF": "1"}
SOA = "ns1.example.org. hostmaster.example.org. 1 7200 3600 1209600 300"


def reply(query, *answers, rcode=dns.rcode.NOERROR, authority=()):
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    for name, rtype, *rdatas in answers:
        response.answer.append(dns.rrset.from_text(name, 300, "IN", rtype, *rdatas))
    for name, rtype, *rdatas in authority:
        response.authority.append(dns.rrset.from_text(name, 300, "IN", rtype, *rdatas))
    return response


class FakeTransport:
    def __init__(self, handler):
        self.handler = handler
        self.sent = []
        self.lock = threading.Lock()

    def _call(self, kind, query, address):
        with self.lock:
            self.sent.append((kind, address))
        result = self.handler(kind, query, address)
        if isinstance(result, BaseException):
            raise result
        return result

    def udp(self, query, address, timeout):
        response = self._call("udp", query, address)
        return response, len(response.to_wire())

    def tcp(self, query, address, timeout):
        return self.udp(query, address, timeout)

    def xfr(self, query, address, timeout):
        for response in self._call("xfr", query, address):
            yield response, len(response.to_wire(max_size=65535))


class NoWalker:
    def locate(self, name, parent, versions):
        raise AssertionError("resolver and custom lookups must not walk the delegation")

    def host_addresses(self, host, versions):
        raise AssertionError("custom IP destinations need no address lookup")


def question(query):
    return query.question[0].name.to_text(), dns.rdatatype.to_text(query.question[0].rdtype)


@unittest.skipUnless(os.getenv("EXPLORER_TEST_API_DSN") and os.getenv("EXPLORER_TEST_WORKER_DSN")
                     and os.getenv("EXPLORER_TEST_ADMIN_DSN"), "requires isolated explorer database roles")
class LookupIntegration(unittest.TestCase):
    def setUp(self):
        self.tag = uuid4().hex[:12]
        self.jobs: set[str] = set()
        self.rate_key = uuid4().hex

        def connection():
            # The API and worker share one store module; route each side to its own database role.
            worker_side = threading.current_thread().name.startswith("lookup")
            return connect(os.environ["EXPLORER_TEST_WORKER_DSN" if worker_side else "EXPLORER_TEST_API_DSN"])

        self.patches = [patch.object(store, "connection", connection),
                        patch.dict(os.environ, EXPLORER_RATE_KEY=self.rate_key)]
        for p in self.patches:
            p.start()
        self.client = TestClient(main.app)

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        # A queued lookup left behind would be run with the real transport by a later worker test.
        with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
            conn.execute("DELETE FROM gdo_explorer.job WHERE id=ANY(%s::uuid[])", (list(self.jobs),))

    def submit(self, body, status=202):
        response = self.client.post("/api/v1/lookups", headers=CSRF, json=body)
        self.assertEqual(response.status_code, status, response.text)
        data = response.json()
        if status == 202:
            self.jobs.add(data["id"])
        return data

    def run_worker(self, handler, job_id):
        """Claim the oldest queued lookup as the worker role and run it with a fake transport."""
        transport = FakeTransport(handler)
        out = {}

        def work():
            with connect(os.environ["EXPLORER_TEST_WORKER_DSN"]) as conn:
                row = worker.claim_lookup(conn)
            out["row"] = row
            if row:
                worker.process_lookup(row)

        with patch.object(lookup, "Transport", lambda: transport), patch.object(lookup, "TraceWalker", NoWalker), \
                patch.object(lookup, "reachable_versions", lambda: ["v4"]):
            thread = threading.Thread(target=work, name="lookup-test")
            thread.start()
            thread.join(60)
        self.assertFalse(thread.is_alive())
        self.assertEqual(str(out["row"]["id"]), job_id)
        return transport

    def results(self, job_id, **params):
        response = self.client.get(f"/api/v1/lookups/{job_id}/results", params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_options_list_enabled_resolvers_only(self):
        options = self.client.get("/api/v1/lookup/options").json()
        ids = [r["id"] for r in options["resolvers"]]
        self.assertEqual(ids[:2], ["google", "cloudflare"])
        self.assertIn("8.8.8.8", options["resolvers"][0]["addresses"])
        self.assertIn("AXFR", options["types"])
        with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
            conn.execute("UPDATE gdo_admin.public_resolver SET enabled=false WHERE id='comodo'")
        try:
            self.assertNotIn("comodo", [r["id"] for r in self.client.get("/api/v1/lookup/options").json()["resolvers"]])
            refused = self.submit({"names": ["example.org"], "servers": {"mode": "resolver", "resolver": "comodo"}}, 422)
            self.assertIn("resolver", refused["detail"]["message"].lower())
        finally:
            with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
                conn.execute("UPDATE gdo_admin.public_resolver SET enabled=true WHERE id='comodo'")

    def test_positive_lookup_queues_zone_verification_for_every_name(self):
        names = [f"auto-{self.tag}-{i}.net." for i in range(5)]
        alias = f"alias-{self.tag}.net."
        job = self.submit({"names": [alias, *names], "types": ["NS"]})

        def answer(_, query, address):
            name, _ = question(query)
            return reply(query, (names[0] if name == alias else name, "NS", "ns.example.org."))

        try:
            self.run_worker(answer, job["id"])
            status = self.client.get(f"/api/v1/lookups/{job['id']}").json()
            self.assertEqual(status["summary"]["discovery_queued"], sorted([alias, *names]))
            with connect(os.environ["EXPLORER_TEST_WORKER_DSN"]) as conn:
                rows = conn.execute("SELECT id,name,priority,state,requester FROM gdo_explorer.job "
                                    "WHERE kind='zone' AND name=ANY(%s) ORDER BY name", ([alias, *names],)).fetchall()
            self.assertEqual([(r["name"], r["priority"], r["state"], r["requester"]) for r in rows],
                             [(name, -1, "queued", "lookup-auto") for name in sorted([alias, *names])])
            for row, confirmed in zip([r for r in rows if r["name"] in names], [False, True]):
                payload = {"result": {"records": [
                    {"role": "child_ns", "zone": row["name"], "owner": row["name"], "value": "ns.example.org."}
                ] if confirmed else [], "reason": "test", "completeness": "partial"}}
                with patch.object(store, "connection", lambda: connect(os.environ["EXPLORER_TEST_WORKER_DSN"])), \
                        patch.object(worker, "collect", return_value=payload), patch.object(worker, "score"):
                    worker.process(dict(id=row["id"], kind="zone", name=row["name"], lookup_auto=True))
            with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
                published = conn.execute("SELECT name FROM gdo_explorer.member WHERE kind='zone' AND name=ANY(%s)",
                                         (names,)).fetchall()
                self.assertEqual([r["name"] for r in published], [names[1]])
        finally:
            with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
                conn.execute("DELETE FROM gdo_explorer.job WHERE kind='zone' AND name=ANY(%s)", ([alias, *names],))

    def test_selected_resolvers_and_custom_server_run_in_one_lookup(self):
        name = f"selected-{self.tag}.example.org"
        job = self.submit({"names": [name], "servers": {"mode": "selected", "resolver_ids": ["quad9", "google"],
                                                      "custom": ["8.8.4.4"]}})
        transport = self.run_worker(lambda _, query, addr: reply(query, (name + ".", "A", addr)), job["id"])
        self.assertCountEqual(transport.sent, [("udp", "8.8.8.8"), ("udp", "9.9.9.9"), ("udp", "8.8.4.4")])
        status = self.client.get(f"/api/v1/lookups/{job['id']}").json()
        self.assertEqual((status["state"], status["progress"]["items_done"], status["summary"]["differing_items"]),
                         ("complete", 1, 1))
        self.assertEqual([s["mode"] for s in status["request"]["servers"]["sources"]], ["resolver", "custom"])
        rows = self.results(job["id"], differs="true")["items"]
        self.assertEqual([(r["ord"], r["server_mode"], r["address"]) for r in rows],
                         [(0, "resolver", "8.8.8.8"), (1, "resolver", "9.9.9.9"), (2, "custom", "8.8.4.4")])

    def test_custom_server_evidence_is_queued_in_the_user_lane_and_resolvers_are_skipped(self):
        name = f"gone-{self.tag}.example.org"

        def negative(_, query, addr):
            response = reply(query, rcode=dns.rcode.NXDOMAIN, authority=[("example.org.", "SOA", SOA)])
            response.flags |= dns.flags.AA
            return response

        job = self.submit({"names": [name], "servers": {"mode": "selected", "resolver_ids": ["google"],
                                                      "custom": ["8.8.4.4"]}})
        self.run_worker(negative, job["id"])
        with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
            queued = conn.execute("SELECT source_key,source_mode,observation->>'qname' AS qname "
                                  "FROM observatory.response_observation WHERE source_key LIKE %s",
                                  (f"explorer:{job['id']}:%",)).fetchall()
            conn.execute("DELETE FROM observatory.response_observation WHERE source_key LIKE %s",
                         (f"explorer:{job['id']}:%",))
        self.assertEqual(queued, [{"source_key": f"explorer:{job['id']}:0:1", "source_mode": "explorer_user",
                                   "qname": name + "."}])

    def test_submit_validates_joins_and_only_the_requester_cancels(self):
        name = f"join-{self.tag}.example.org"
        body = {"names": [name, "224.0.0.1", "bad..name", "8.8.4.4"], "types": ["A", "MX"],
                "servers": {"mode": "resolver", "resolver": "google"}}
        self.assertEqual(self.client.post("/api/v1/lookups", json=body).status_code, 403)
        self.assertEqual(self.submit(dict(body, options={"bogus": True}), 422)["detail"][0]["type"], "extra_forbidden")
        nothing = self.submit({"names": ["224.0.0.1", "", "bad..name"]}, 422)["detail"]
        self.assertEqual([r["line"] for r in nothing["rejected"]], [1, 3])

        first = self.submit(body)
        self.assertEqual((first["state"], first["joined"], first["names"], first["total"]), ("queued", False, 2, 3))
        self.assertEqual([r["line"] for r in first["rejected"]], [2, 3])
        # The same names typed differently are the same request, so they join the queued job.
        again = self.submit(dict(body, names=[name.upper() + ".", "8.8.4.4"]))
        self.assertEqual((again["id"], again["joined"]), (first["id"], True))

        status = self.client.get(f"/api/v1/lookups/{first['id']}").json()
        self.assertEqual((status["state"], status["name_count"], status["progress"]["items_total"]), ("queued", 2, 3))
        self.assertNotIn("names", status["request"])
        full = self.client.get(f"/api/v1/lookups/{first['id']}", params={"names": "true"}).json()
        self.assertEqual([n["name"] for n in full["request"]["names"]], [name + ".", "4.4.8.8.in-addr.arpa."])
        self.assertEqual(self.client.get(f"/api/v1/discoveries/{first['id']}").status_code, 404)
        self.assertEqual(self.client.get(f"/api/v1/rdap/discoveries/{first['id']}").status_code, 404)

        with patch.dict(os.environ, EXPLORER_RATE_KEY=uuid4().hex):
            other = self.client.post(f"/api/v1/lookups/{first['id']}/cancel", headers=CSRF)
        self.assertEqual(other.status_code, 403, other.text)
        cancelled = self.client.post(f"/api/v1/lookups/{first['id']}/cancel", headers=CSRF)
        self.assertEqual(cancelled.json(), {"id": first["id"], "state": "partial", "cancel_requested": True})
        self.assertEqual(self.client.post(f"/api/v1/lookups/{first['id']}/cancel", headers=CSRF).json()["state"],
                         "partial")
        status = self.client.get(f"/api/v1/lookups/{first['id']}").json()
        self.assertEqual((status["state"], status["summary"]), ("partial", {"reason": "cancelled"}))
        # A cancelled lookup no longer absorbs identical requests.
        fresh = self.submit(body)
        self.assertNotEqual(fresh["id"], first["id"])
        self.assertFalse(fresh["joined"])
        self.assertEqual(self.client.get(f"/api/v1/lookups/{uuid4()}").status_code, 404)

    def test_worker_lane_stores_results_for_paging_filters_and_export(self):
        diff, down = f"diff-{self.tag}.example.org.", f"down-{self.tag}.example.org."
        body = {"names": [diff, down, "8.8.4.4"], "types": ["A", "TXT"],
                "servers": {"mode": "resolver", "resolver": "google"},
                "options": {"all_addresses": True, "retries": 0}}
        job = self.submit(body)["id"]

        def handler(kind, query, address):
            name, rtype = question(query)
            if name == diff and rtype == "A":
                return reply(query, (diff, "A", "192.0.2.10" if address == "8.8.8.8" else "192.0.2.11"))
            if name == diff:
                return reply(query, rcode=dns.rcode.NXDOMAIN, authority=[("example.org.", "SOA", SOA)])
            if name == down:
                return dns.exception.Timeout() if address == "8.8.4.4" else reply(query, rcode=dns.rcode.SERVFAIL)
            return reply(query, (name, "PTR", "dns.google."))

        transport = self.run_worker(handler, job)
        self.assertEqual(sorted({a for _, a in transport.sent}), ["8.8.4.4", "8.8.8.8"])
        self.assertEqual(len(transport.sent), 10)

        status = self.client.get(f"/api/v1/lookups/{job}").json()
        self.assertEqual(status["state"], "complete")
        self.assertEqual(status["progress"], {"items_done": 5, "items_total": 5, "queries": 10})
        summary = status["summary"]
        self.assertEqual(summary["outcomes"], {"NOERROR": 4, "NXDOMAIN": 2, "SERVFAIL": 2, "ERROR": 2})
        self.assertEqual((summary["queries"], summary["records"], summary["differing_items"], summary["reason"]),
                         (10, 6, 3, "complete"))

        everything = self.results(job)
        self.assertIsNone(everything["next_cursor"])
        rows = everything["items"]
        self.assertEqual([(r["item"], r["ord"]) for r in rows], [(i, o) for i in range(5) for o in range(2)])
        first = rows[0]
        self.assertEqual((first["name"], first["qtype"], first["server_label"], first["address"], first["transport"]),
                         (diff, "A", "Google Public DNS", "8.8.8.8", "udp"))
        self.assertEqual(first["records"], [{"section": 0, "idx": 0, "owner": diff, "ttl": 300, "class": "IN",
                                             "type": "A", "rdata": "192.0.2.10"}])
        self.assertFalse(first["records_truncated"])
        self.assertEqual(rows[2]["records"][0]["section"], 1)

        def keys(**params):
            return [(r["item"], r["ord"]) for r in self.results(job, **params)["items"]]

        self.assertEqual(len(keys(rcode="NOERROR")), 4)
        self.assertEqual(len(keys(rcode="NXDOMAIN")), 2)
        errors = self.results(job, rcode="ERROR")["items"]
        self.assertEqual([(r["error"], r["address"]) for r in errors], [("timeout", "8.8.4.4")] * 2)
        self.assertEqual(sorted({i for i, _ in keys(differs="true")}), [0, 2, 3])
        self.assertEqual(keys(q="192.0.2.11"), [(0, 1)])
        self.assertEqual(len(keys(q=f"DOWN-{self.tag}")), 4)
        self.assertEqual(len(keys(q="google public")), 10)
        self.assertEqual(keys(q="%"), [])
        self.assertEqual(keys(step="trace"), [])

        paged, cursor = [], None
        while True:
            page = self.results(job, limit=3, **({"cursor": cursor} if cursor else {}))
            paged += [(r["item"], r["ord"]) for r in page["items"]]
            cursor = page["next_cursor"]
            if not cursor:
                break
        self.assertEqual(paged, [(r["item"], r["ord"]) for r in rows])
        self.assertEqual(self.client.get(f"/api/v1/lookups/{job}/results", params={"cursor": "x"}).status_code, 422)

        exported = self.client.get(f"/api/v1/lookups/{job}/export", params={"format": "csv"})
        self.assertEqual(exported.status_code, 200)
        self.assertIn(f'lookup-{job}.csv', exported.headers["content-disposition"])
        table = list(csv.DictReader(io.StringIO(exported.text)))
        self.assertEqual(list(table[0]), list(EXPORT_COLUMNS))
        # One line per record, plus one for each query that returned none.
        self.assertEqual(len(table), 6 + 4)
        self.assertEqual({r["section"] for r in table}, {"answer", "authority", ""})
        as_json = self.client.get(f"/api/v1/lookups/{job}/export", params={"format": "json"}).json()
        self.assertEqual(len(as_json), len(table))
        self.assertEqual(as_json[0]["rdata"], "192.0.2.10")

    def test_zone_transfer_streams_records_in_batches(self):
        zone = f"axfr-{self.tag}.example.org."
        body = {"names": [zone], "types": ["AXFR"], "servers": {"mode": "custom", "custom": ["9.9.9.9"]}}
        job = self.submit(body)["id"]
        per_message, messages = 500, 9

        def handler(kind, query, address):
            self.assertEqual((kind, address), ("xfr", "9.9.9.9"))
            out = [reply(query, (zone, "SOA", SOA))]
            for m in range(messages):
                response = reply(query)
                for i in range(per_message):
                    response.answer.append(dns.rrset.from_text(f"h{m}-{i}.{zone}", 60, "IN", "A", "192.0.2.1"))
                out.append(response)
            out.append(reply(query, (zone, "SOA", SOA)))
            return out

        self.run_worker(handler, job)
        total = per_message * messages + 2
        status = self.client.get(f"/api/v1/lookups/{job}").json()
        self.assertEqual((status["state"], status["summary"]["records"]), ("complete", total))
        row = self.results(job)["items"][0]
        self.assertEqual((row["record_count"], row["messages"], row["transport"], row["error"]),
                         (total, messages + 2, "tcp", None))
        self.assertEqual((len(row["records"]), row["records_truncated"]), (100, True))

        seen, cursor = [], None
        while True:
            page = self.client.get(f"/api/v1/lookups/{job}/results/0/0/records",
                                   params={"limit": 2000, **({"cursor": cursor} if cursor else {})}).json()
            seen += [(r["section"], r["idx"]) for r in page["items"]]
            cursor = page["next_cursor"]
            if not cursor:
                break
        self.assertEqual(seen, [(0, i) for i in range(total)])

    def test_running_lookup_stops_after_cancel(self):
        # More names than the worker runs at once, so the cancel lands before every name was started.
        names = [f"n{i}-{self.tag}.example.org" for i in range(lookup.CONCURRENCY * 3)]
        body = {"names": names, "servers": {"mode": "resolver", "resolver": "google"}, "options": {"retries": 0}}
        job = self.submit(body)["id"]
        started, release = threading.Event(), threading.Event()
        holder = {}

        def handler(kind, query, address):
            started.set()
            release.wait(30)
            return reply(query, rcode=dns.rcode.NXDOMAIN)

        def cancel_when_running():
            started.wait(30)
            response = self.client.post(f"/api/v1/lookups/{job}/cancel", headers=CSRF)
            holder["cancel"] = (response.status_code, response.json())
            holder["joined"] = self.submit(body)
            # The worker notices a cancel at its next progress flush.
            time.sleep(lookup.FLUSH_SECONDS * 2.5)
            release.set()

        helper = threading.Thread(target=cancel_when_running)
        helper.start()
        self.run_worker(handler, job)
        helper.join(30)
        self.assertEqual(holder["cancel"], (200, {"id": job, "state": "running", "cancel_requested": True}))
        # The new request did not join the lookup that was winding down.
        self.assertNotEqual(holder["joined"]["id"], job)
        status = self.client.get(f"/api/v1/lookups/{job}").json()
        self.assertEqual((status["state"], status["summary"]["reason"]), ("partial", "cancelled"))
        progress = status["progress"]
        # Only the queries already in flight were answered; skipped names do not count as done.
        self.assertEqual(progress["items_done"], progress["queries"])
        self.assertLess(progress["items_done"], len(names))
        self.assertEqual(status["summary"]["queries"], progress["queries"])
        again = self.client.post(f"/api/v1/lookups/{job}/cancel", headers=CSRF)
        self.assertEqual((again.status_code, again.json()["state"]), (200, "partial"))
        self.client.post(f"/api/v1/lookups/{holder['joined']['id']}/cancel", headers=CSRF)

    def test_failed_lookup_is_recorded_without_a_traceback(self):
        job = self.submit({"names": [f"fail-{self.tag}.example.org"], "options": {"retries": 0},
                           "servers": {"mode": "resolver", "resolver": "google"}})["id"]
        with patch.object(lookup, "summarize", side_effect=RuntimeError("boom")), \
                self.assertLogs("apps.explorer_api.worker", "ERROR"):
            self.run_worker(lambda kind, query, address: reply(query), job)
        status = self.client.get(f"/api/v1/lookups/{job}").json()
        self.assertEqual((status["state"], status["summary"]), ("failed", {"reason": "failed"}))

    def test_housekeeping_deletes_lookups_after_thirty_days(self):
        old = self.submit({"names": [f"old-{self.tag}.example.org"]})["id"]
        recent = self.submit({"names": [f"recent-{self.tag}.example.org"]})["id"]
        with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
            for job, age in ((old, "31 days"), (recent, "29 days")):
                conn.execute("UPDATE gdo_explorer.job SET state='complete',updated_at=now()-%s::interval WHERE id=%s",
                             (age, job))
                conn.execute("INSERT INTO gdo_explorer.lookup_query(job_id,item,ord,step,name,qtype,qclass,server_mode)"
                             " VALUES (%s,0,0,'query','old.example.org.','A','IN','resolver')", (job,))
                conn.execute("INSERT INTO gdo_explorer.lookup_record(job_id,item,ord,section,idx,owner,ttl,class,type,"
                             "rdata) VALUES (%s,0,0,0,0,'old.example.org.',60,'IN','A','192.0.2.1')", (job,))
        with connect(os.environ["EXPLORER_TEST_WORKER_DSN"]) as conn:
            worker.housekeep(conn, recover=False)
        gone = self.client.get(f"/api/v1/lookups/{old}")
        self.assertEqual(gone.status_code, 404)
        self.assertIn("30 days", gone.json()["detail"])
        self.assertEqual(self.client.get(f"/api/v1/lookups/{recent}").json()["state"], "complete")
        with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
            left = conn.execute("SELECT (SELECT count(*) FROM gdo_explorer.lookup_query WHERE job_id=%s) AS q,"
                                "(SELECT count(*) FROM gdo_explorer.lookup_record WHERE job_id=%s) AS r",
                                (old, old)).fetchone()
        self.assertEqual((left["q"], left["r"]), (0, 0))

    def test_api_role_cannot_write_results(self):
        job = self.submit({"names": [f"role-{self.tag}.example.org"]})["id"]
        with connect(os.environ["EXPLORER_TEST_API_DSN"]) as conn, self.assertRaises(psycopg.errors.InsufficientPrivilege):
            conn.execute("INSERT INTO gdo_explorer.lookup_query(job_id,item,ord,step,name,qtype,qclass,server_mode)"
                         " VALUES (%s,0,0,'query','x.example.org.','A','IN','resolver')", (job,))
        with connect(os.environ["EXPLORER_TEST_API_DSN"]) as conn, self.assertRaises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM gdo_admin.public_resolver")


@unittest.skipUnless(os.environ.get("GDO_TEST_POSTGRES_DSN"), "Set GDO_TEST_POSTGRES_DSN for isolated database tests")
class ResolverAdministration(unittest.TestCase):
    def setUp(self):
        self.owner = os.environ["GDO_TEST_POSTGRES_DSN"]
        self.database = "gdo_resolvers_" + uuid4().hex
        with psycopg.connect(self.owner, autocommit=True) as c:
            c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(self.database)))
        self.dsn = make_conninfo(self.owner, dbname=self.database)
        db.migrate(self.dsn, Path("deploy/postgres/migrations"))
        db.provision_admin(self.dsn, "test_admin_password")
        self.admin_dsn = make_conninfo(self.dsn, user="observatory_admin", password="test_admin_password")

    def tearDown(self):
        with psycopg.connect(self.owner, autocommit=True) as c:
            c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(self.database)))

    def published(self):
        with connect(self.dsn) as c:
            return {r["id"]: [str(a) for a in r["addresses"]]
                    for r in c.execute("SELECT id,addresses FROM gdo_explorer.resolvers")}

    def test_resolver_list_is_revisioned_and_feeds_the_explorer_view(self):
        listed = admin.resolvers(self.admin_dsn)
        self.assertEqual([r["id"] for r in listed["resolvers"]][:3], ["google", "cloudflare", "quad9"])
        self.assertEqual(len(listed["resolvers"]), 8)
        rev = listed["revision"]

        admin.save_resolver(self.admin_dsn, rev, "lab", " Lab resolver ", ["9.9.9.10", "9.9.9.10", "2620:fe::10"],
                            True, 5, create=True)
        with self.assertRaises(admin.Conflict):
            admin.save_resolver(self.admin_dsn, rev, "other", "Stale", ["9.9.9.11"], True, 0, create=True)
        rev = admin.resolvers(self.admin_dsn)["revision"]
        with self.assertRaises(admin.Conflict):
            admin.save_resolver(self.admin_dsn, rev, "lab", "Duplicate", ["9.9.9.11"], True, 0, create=True)
        first = admin.resolvers(self.admin_dsn)
        self.assertEqual(first["resolvers"][0], first["resolvers"][0] | {
            "id": "lab", "label": "Lab resolver", "addresses": ["9.9.9.10", "2620:fe::10"], "enabled": True})
        self.assertEqual(self.published()["lab"], ["9.9.9.10", "2620:fe::10"])

        for bad in (["0.0.0.0"], ["224.0.0.1"], ["fe80::1%eth0"], ["not-an-ip"], []):
            with self.assertRaises(ValueError):
                admin.save_resolver(self.admin_dsn, first["revision"], "lab", "Lab", bad, True, 5, create=False)
        with self.assertRaises(ValueError):
            admin.save_resolver(self.admin_dsn, first["revision"], "Bad_ID", "Lab", ["9.9.9.9"], True, 5, create=True)

        admin.save_resolver(self.admin_dsn, first["revision"], "lab", "Lab", ["9.9.9.12"], False, 5, create=False)
        self.assertNotIn("lab", self.published())
        rev = admin.resolvers(self.admin_dsn)["revision"]
        with self.assertRaises(admin.NotFound):
            admin.save_resolver(self.admin_dsn, rev, "missing", "Missing", ["9.9.9.9"], True, 0, create=False)
        rev = admin.resolvers(self.admin_dsn)["revision"]
        admin.delete_resolver(self.admin_dsn, rev, "lab")
        rev = admin.resolvers(self.admin_dsn)["revision"]
        with self.assertRaises(admin.NotFound):
            admin.delete_resolver(self.admin_dsn, rev, "lab")
        with connect(self.dsn) as c:
            actions = [r["action"] for r in c.execute("SELECT action FROM gdo_admin.change_log ORDER BY revision")]
        self.assertEqual(actions[-3:], ["add resolver lab", "edit resolver lab", "delete resolver lab"])


if __name__ == "__main__":
    unittest.main()
