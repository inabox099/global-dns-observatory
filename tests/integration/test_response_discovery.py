import base64
import os
import unittest
from uuid import uuid4

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import psycopg
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb

from apps.discovery import main as discovery
from global_dns_observatory.contracts.models import Attempt, Event, Manifest, Record, TraceResult, now, scope_key
from global_dns_observatory.storage.postgres import database as db
from global_dns_observatory.storage.postgres import recurrence
from tests.integration import test_pipeline as pipeline

SOA = "ns.fixture. hostmaster.fixture. 1 7200 900 1209600 300"


def wires(qname, qtype, *, rcode=dns.rcode.NOERROR, answer=(), authority=(), aa=True, mismatch=False):
    query = dns.message.make_query(qname, qtype)
    query.flags &= ~dns.flags.RD
    response = dns.message.make_response(query)
    if mismatch:
        response.id = (query.id + 1) % 65536
    if aa:
        response.flags |= dns.flags.AA
    response.set_rcode(rcode)
    response.answer.extend(dns.rrset.from_text(o, 300, "IN", t, v) for o, t, v in answer)
    response.authority.extend(dns.rrset.from_text(o, 300, "IN", t, v) for o, t, v in authority)
    return (base64.b64encode(query.to_wire()).decode(), base64.b64encode(response.to_wire()).decode(),
            response.flags, response.rcode())


def observation(qname, apex, *, rcode=3, aa=True):
    return {"v": 1, "qname": qname, "qtype": "A", "rcode": rcode, "aa": aa, "rd": False, "chain": [],
            "answer_types": [], "answer_soa": [], "auth_soa": [apex], "auth_ns": []}


@unittest.skipUnless(os.environ.get("GDO_TEST_POSTGRES_DSN"), "Set GDO_TEST_POSTGRES_DSN for disposable database tests")
class ResponseDiscoveryTests(unittest.TestCase):
    setUp = pipeline.PipelineTests.setUp
    tearDown = pipeline.PipelineTests.tearDown
    inventory = pipeline.PipelineTests.inventory
    grant = pipeline.PipelineTests.grant

    def attempt(self, qname, qtype, stamp, **kwargs):
        request, response, flags, rcode = wires(qname, qtype, **kwargs)
        return Attempt(branch="main", qname=qname, qtype=qtype, endpoint="192.0.2.1", port=53, transport="udp",
                       started_at=stamp, finished_at=stamp, duration_ms=1, outcome="response", flags=flags,
                       rcode=rcode, request_wire=request, response_wire=response)

    def trace_events(self, task):
        stamp = now()
        ns = self.attempt("fixture.", "NS", stamp, answer=[("fixture.", "NS", "ns.fixture.")], aa=False)
        unknown = self.attempt("www.sub.fixture.", "A", stamp, rcode=dns.rcode.NXDOMAIN,
                               authority=[("sub.fixture.", "SOA", SOA)])
        known = self.attempt("www.fixture.", "A", stamp, authority=[("fixture.", "SOA", SOA)])
        stray = self.attempt("www.stray.fixture.", "A", stamp, rcode=dns.rcode.NXDOMAIN,
                             authority=[("stray.fixture.", "SOA", SOA)], mismatch=True)
        attempts = [ns, unknown, known, stray]
        record = Record(measurement_id=ns.measurement_id, zone="fixture.", parent_zone=".", owner="fixture.",
                        rrtype="NS", value="ns.fixture.", role="parent_ns", ttl=300, endpoint=ns.endpoint,
                        observed_at=stamp)
        result = TraceResult(target=task.target, completeness="complete", reason="fixture", records=[record],
                             attempt_count=len(attempts),
                             scope_complete=[scope_key("parent_ns", "fixture.", ".", ns.endpoint)],
                             started_at=stamp, finished_at=stamp)
        events = [Event.for_task(task, kind="attempt", attempt=a) for a in attempts]
        events.append(Event.for_task(task, kind="result", result=result))
        events.append(Event.for_task(task, kind="finished", manifest=Manifest(
            members={str(e.event_id): e.digest() for e in events}, result_event_id=events[-1].event_id)))
        return events, unknown, known

    def drain(self, conn):
        outcomes = []
        while (outcome := discovery.process_one(conn)) is not None:
            outcomes.append(outcome)
        return outcomes

    def queue(self, conn, key, mode, obs):
        conn.execute("INSERT INTO observatory.response_observation(source_key,source_mode,observed_at,observation) "
                     "VALUES(%s,%s,now(),%s)", (key, mode, Jsonb(obs)))

    def inventoried(self, conn, zone):
        """(core source, discovered group, dns_trace minutes, in Explorer) for one zone."""
        core = conn.execute(
            "SELECT s.reference,g.name AS grp,t.interval_minutes FROM observatory.dns_name n "
            "LEFT JOIN observatory.manual_entry m ON m.name_id=n.name_id AND m.withdrawn_revision_id IS NULL "
            "LEFT JOIN observatory.inventory_source s ON s.source_id=m.source_id "
            "LEFT JOIN gdo_admin.member gm ON gm.name_id=n.name_id "
            "LEFT JOIN gdo_admin.zone_group g ON g.id=gm.group_id "
            "LEFT JOIN gdo_admin.timer t ON t.name_id=n.name_id AND t.probe_type='dns_trace' "
            "WHERE n.canonical_name=%s", (zone,)).fetchone()
        explorer = conn.execute("SELECT 1 FROM gdo_explorer.discovered_zone WHERE zone=%s", (zone,)).fetchone()
        return (core["reference"], core["grp"], core["interval_minutes"], explorer is not None) if core else None

    def test_core_ingest_queues_evidence_and_worker_admits_and_inventories_apexes(self):
        task = self.grant()
        events, unknown, known = self.trace_events(task)
        for event in events:
            db.ingest(self.dsn, event)
        for event in events:  # Redelivery stores nothing new.
            db.ingest(self.dsn, event)
        with db.connect(self.dsn) as conn:
            conn.autocommit = True
            keys = {r["source_key"] for r in conn.execute(
                "SELECT source_key FROM observatory.response_observation WHERE source_mode='core'")}
            self.assertEqual(keys, {f"core:{unknown.measurement_id}", f"core:{known.measurement_id}"})
            tasks = conn.execute("SELECT count(*) AS n FROM observatory.probe_task").fetchone()["n"]
            self.assertEqual(sorted(self.drain(conn)), ["added", "duplicate"])
            rows = {r["apex"]: r["outcome"] for r in conn.execute(
                "SELECT apex,outcome FROM observatory.response_observation")}
            self.assertEqual(rows, {"sub.fixture.": "added", "fixture.": "duplicate"})
            candidate = conn.execute(
                "SELECT c.candidate_id,c.state,d.decision,d.actor FROM observatory.zone_candidate c "
                "JOIN observatory.dns_name n USING (name_id) JOIN observatory.admission_decision d USING (candidate_id) "
                "WHERE n.canonical_name='sub.fixture.'").fetchone()
            self.assertEqual((candidate["state"], candidate["decision"], candidate["actor"]),
                             ("admitted", "admit", "response_apex:1"))
            provenance = conn.execute("SELECT source_mode,basis,first_subject,sightings "
                                      "FROM observatory.candidate_observation o JOIN observatory.zone_candidate c "
                                      "USING (candidate_id) JOIN observatory.dns_name n USING (name_id) "
                                      "WHERE n.canonical_name='sub.fixture.'").fetchall()
            self.assertEqual(provenance, [{"source_mode": "core", "basis": "soa_negative",
                                           "first_subject": "www.sub.fixture.", "sightings": 1}])
            self.assertEqual(self.inventoried(conn, "sub.fixture."),
                             ("discovery:response_apex", "Discovered zones", 1440, True))
            # The operator's own inventory and schedule for an existing zone stay untouched.
            self.assertEqual(self.inventoried(conn, "fixture.")[:3], ("test", None, None))
            # Discovery never submits tasks itself; the due timer does.
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM observatory.probe_task").fetchone()["n"], tasks)
        recurrence.feed_recurring(self.dsn)
        with db.connect(self.dsn) as conn:
            traced = conn.execute("SELECT probe_type,recurring FROM observatory.probe_task WHERE target='sub.fixture.'"
                                  ).fetchall()
        self.assertEqual(traced, [{"probe_type": "dns_trace", "recurring": True}])

    def test_worker_deduplicates_respects_rejections_and_filters(self):
        with db.connect(self.dsn) as conn:
            conn.autocommit = True
            kept = db.get_name(conn, "kept.org.")
            conn.execute("INSERT INTO observatory.zone_candidate(candidate_id,name_id,state) VALUES(%s,%s,'rejected')",
                         (uuid4(), kept))
            conn.execute("""UPDATE observatory.discovery_policy
                            SET scope_filters = scope_filters || '{"operator_deny_list": ["test."]}' WHERE active""")
            self.queue(conn, "core:a", "core", observation("www.new.org.", "new.org."))
            self.queue(conn, "explorer:00000000-0000-0000-0000-000000000001:b", "explorer_trace",
                       observation("mail.new.org.", "new.org."))
            self.queue(conn, "core:c", "core", observation("x.kept.org.", "kept.org."))
            self.queue(conn, "core:d", "core", observation("www.foo.test.", "foo.test."))
            self.queue(conn, "core:e", "core", observation("www.no-claim.org.", "other.org."))
            self.queue(conn, "core:f", "core", {"v": 1, "qname": 7})
            self.queue(conn, "explorer:00000000-0000-0000-0000-000000000001:g", "explorer_user",
                       observation("www.user.org.", "user.org."))
            self.assertEqual(self.drain(conn),
                             ["added", "duplicate", "duplicate", "rejected", "no_claim", "malformed", "added"])
            state = conn.execute("SELECT c.state FROM observatory.zone_candidate c JOIN observatory.dns_name n "
                                 "USING (name_id) WHERE n.canonical_name='kept.org.'").fetchone()["state"]
            self.assertEqual(state, "rejected")
            self.assertEqual(self.inventoried(conn, "kept.org."), (None, None, None, False))
            self.assertEqual(self.inventoried(conn, "user.org."),
                             ("discovery:response_apex", "Discovered zones", 1440, True))
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM observatory.admission_decision").fetchone()["n"], 2)
            modes = conn.execute("SELECT o.source_mode FROM observatory.candidate_observation o "
                                 "JOIN observatory.zone_candidate c USING (candidate_id) "
                                 "JOIN observatory.dns_name n USING (name_id) WHERE n.canonical_name='new.org.' "
                                 "ORDER BY 1").fetchall()
            self.assertEqual([m["source_mode"] for m in modes], ["core", "explorer_trace"])
            conn.execute("UPDATE observatory.response_observation SET processed_at=now()-interval '8 days' "
                         "WHERE processed_at IS NOT NULL")
            self.assertEqual(discovery.cleanup(conn), 7)
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM observatory.candidate_observation"
                                          ).fetchone()["n"], 4)

    def test_backlog_is_admitted_by_the_runtime_role_and_withdrawals_stick(self):
        db.provision_runtime(self.dsn, "runtime-test")
        with db.connect(self.dsn) as conn:
            waiting = db.get_name(conn, "waiting.org.")
            candidate = uuid4()
            conn.execute("INSERT INTO observatory.zone_candidate(candidate_id,name_id,state) "
                         "VALUES(%s,%s,'pending_review')", (candidate, waiting))
            conn.execute("INSERT INTO observatory.admission_decision(decision_id,candidate_id,decision,actor,reason,"
                         "policy_version) VALUES(%s,%s,'review',%s,'old',1)", (uuid4(), candidate, discovery.ACTOR))
        runtime = make_conninfo(self.dsn, user="observatory_runtime", password="runtime-test")
        with db.connect(runtime) as conn:
            conn.autocommit = True
            self.assertEqual(discovery.admit_backlog(conn), 1)
            self.assertEqual(discovery.admit_backlog(conn), 0)
        with db.connect(self.dsn) as conn:
            conn.autocommit = True
            self.assertEqual(conn.execute("SELECT state FROM observatory.zone_candidate WHERE candidate_id=%s",
                                          (candidate,)).fetchone()["state"], "admitted")
            self.assertEqual(self.inventoried(conn, "waiting.org."),
                             ("discovery:response_apex", "Discovered zones", 1440, True))
            conn.execute("UPDATE observatory.manual_entry SET withdrawn_revision_id=added_revision_id "
                         "WHERE name_id=%s", (waiting,))
            self.queue(conn, "core:again", "core", observation("www.waiting.org.", "waiting.org."))
            self.assertEqual(self.drain(conn), ["duplicate"])
            self.assertIsNone(self.inventoried(conn, "waiting.org.")[0])

    def test_explorer_schedules_discovered_zones_daily(self):
        db.provision_runtime(self.dsn, "runtime-test")
        db.provision_explorer(self.dsn, "api-test", "worker-test")
        with db.connect(self.dsn) as conn:
            conn.execute("INSERT INTO gdo_explorer.discovered_zone(zone) VALUES('a.org.'),('b.org.'),('c.org.')")
            conn.execute("INSERT INTO gdo_explorer.job(kind,name,requester,state) VALUES('zone','c.org.','x','queued')")
        worker = make_conninfo(self.dsn, user="gdo_explorer_worker", password="worker-test")
        schedule = "SELECT gdo_explorer.schedule_discovered(interval '24 hours',%s) AS added"
        with db.connect(worker) as conn:
            conn.autocommit = True
            self.assertEqual(conn.execute(schedule, (1,)).fetchone()["added"], 1)
            self.assertEqual(conn.execute(schedule, (1,)).fetchone()["added"], 0)  # Window full.
            self.assertEqual(conn.execute(schedule, (10,)).fetchone()["added"], 1)  # c.org. is already queued.
            self.assertEqual(conn.execute(schedule, (10,)).fetchone()["added"], 0)  # Not due again for a day.
        with db.connect(self.dsn) as conn:
            jobs = conn.execute("SELECT name,priority FROM gdo_explorer.job WHERE requester='discovery-auto' "
                                "ORDER BY name").fetchall()
            self.assertEqual([(j["name"], j["priority"]) for j in jobs], [("a.org.", -2), ("b.org.", -2)])
            conn.execute("UPDATE gdo_explorer.discovered_zone SET scheduled_at=now()-interval '25 hours'")
            conn.execute("UPDATE gdo_explorer.job SET state='complete',updated_at=now()-interval '25 hours'")
        with db.connect(worker) as conn:
            self.assertEqual(conn.execute(schedule, (10,)).fetchone()["added"], 3)

    def test_explorer_worker_appends_only_through_the_bounded_function(self):
        db.provision_runtime(self.dsn, "runtime-test")
        db.provision_explorer(self.dsn, "api-test", "worker-test")
        job = uuid4()
        entry = {"source_key": f"explorer:{job}:1:0", "source_mode": "explorer_user",
                 "observed_at": now().isoformat(), "observation": observation("a.zone.org.", "zone.org.")}
        worker = make_conninfo(self.dsn, user="gdo_explorer_worker", password="worker-test")
        with db.connect(worker) as conn:
            conn.autocommit = True
            enqueue = "SELECT gdo_explorer.enqueue_discovery(%s) AS added"
            self.assertEqual(conn.execute(enqueue, (Jsonb([entry]),)).fetchone()["added"], 1)
            self.assertEqual(conn.execute(enqueue, (Jsonb([entry]),)).fetchone()["added"], 0)
            for bad in ({**entry, "source_mode": "core"}, {**entry, "source_key": "core:1"},
                        {**entry, "observation": []}):
                with self.assertRaises(psycopg.errors.RaiseException):
                    conn.execute(enqueue, (Jsonb([bad]),))
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute("INSERT INTO observatory.response_observation(source_key,source_mode,observed_at,"
                             "observation) VALUES('core:x','core',now(),'{}')")
        api = make_conninfo(self.dsn, user="gdo_explorer_api", password="api-test")
        with db.connect(api) as conn, self.assertRaises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT gdo_explorer.enqueue_discovery('[]')")


if __name__ == "__main__":
    unittest.main()
