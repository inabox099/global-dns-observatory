# Admin console

The optional React console and FastAPI service manage **configuration**, not probe
results. The scheduler reads PostgreSQL independently of the web service. Saving an
inventory entry or interval does not run a probe. Use Grafana for results and the
existing CLI for the whole-IANA sweep.

## Enable on localhost

Keep the same Compose project name as the existing deployment. If upgrading an
older service stack, [migrate its data first](operations.md#upgrading-the-service-stack).
From the repository root:

1. Add `GDO_ADMIN_DB_PASSWORD` to your private `.env` or exported environment.
   Generate an independent random value, for example with `openssl rand -hex 32`.
   This is a PostgreSQL service credential, **not** the browser password. Do not
   reuse the database owner, worker or Grafana password.
2. Create the interactive login password hash. Use the project's Python environment
   (Python 3.14+). Only the hash is written to the file:

   ```sh
   install -d -m 711 local-admin
   (umask 077; .venv/bin/python -m apps.admin_api.password > local-admin/password.hash) &&
     chmod 0444 local-admin/password.hash
   ```

   Directory execute-only permissions allow the non-root container UID to read
   the mode-0444 hash without allowing it to list the directory. Never put this file,
   your `.env`, or your login password in source control.
3. Build and start the updated services using the admin override:

   ```sh
   P=gdo-mvp
   podman-compose -p "$P" -f compose.yaml -f compose.admin.yaml up -d --build
   podman-compose -p "$P" -f compose.yaml -f compose.admin.yaml ps
   ```

   For Docker use `docker compose` instead. The migration service must exit
   successfully. It provisions the dedicated admin DB role when the credential
   is supplied. Open **<http://127.0.0.1:8080>** and enter the browser password.
   Use one hostname consistently: sessions are same-origin. Do not publish the
   port externally or expose the service through a reverse proxy.

For authorized endpoint-based **record checks**, supply the existing reviewed
operator policy using all four files, in this order:

```sh
podman-compose -p "$P" -f compose.yaml -f compose.policy.yaml \
  -f compose.admin.yaml -f compose.admin-policy.yaml up -d --build
```

The scheduler, worker and API need the same policy directory for these checks.
Do not grant authorization merely to clear a blocked timer. Without a scope
the schedule cannot submit the check. DNS trace and RDAP do not need an
endpoint grant. The API has neither RabbitMQ credentials nor a container socket.
To let the console edit the policy, see the next section.

## Manage the authorization policy

**Authorization policy** shows the policy file in use and its status: *not
configured*, *file missing*, *invalid* or *loaded*. It lists every authorization and
whether it is in effect or why workers would deny it. It also shows the recursion
fixture and the rate-limit plan, with its maximum sends and duration per zone and
endpoint. The file remains the single source of truth. The worker, scheduler and CLI
read it for every task, so a saved change applies to the next check they start,
without restarts. Removing an authorization stops the recurring schedules that
use it, and workers deny its queued tasks that have not started; a running check
finishes. Inventory, groups and logins never grant authorization.

By default the console shows the policy **read-only**. To edit it in the browser:

1. Make the policy directory writable by the container user, UID 10001:

   ```sh
   # rootless Podman
   podman unshare chown 10001:10001 local-policy local-policy/policy.yaml
   # rootful Docker
   sudo chown 10001:10001 local-policy local-policy/policy.yaml
   ```

   Mount the directory, never the single file: saving replaces `policy.yaml`
   atomically and the read-only mounts of the scheduler and worker see the new
   file. Afterwards edit the file from the host with `podman unshare` or `sudo`,
   or in the console.
2. Start the admin service with `compose.admin-policy-edit.yaml` **instead of**
   `compose.admin-policy.yaml`, and keep `compose.policy.yaml` so the scheduler
   and workers read the same directory:

   ```sh
   podman-compose -p "$P" -f compose.yaml -f compose.policy.yaml \
     -f compose.admin.yaml -f compose.admin-policy-edit.yaml up -d --build
   ```

To change the policy, open **Manage authorizations**. Add or remove entries, or
configure the fixture or rate-limit plan, then choose **Review changes**. The review
lists added and removed authorizations and how many recurring schedules and queued
or running tasks use the removed ones. It also shows the rate-limit budget per zone
and endpoint. Saving asks for the admin password again and for confirmation that
you operate the endpoints or have written permission to test them. Wrong passwords
count toward the login throttle. On a zone, **Add authorization…** under a check
without an authorized scope opens this section with the zone and check filled in.

The console refuses a policy the worker could not use safely:

- zones other than the primary target (`example.com.` here; `PRIMARY_TARGET`) and
  `<label>.<tld>.` (`SWEEP_LABEL`; both in `src/global_dns_observatory/sweep/targets.py`), non-public or non-unicast endpoint
  addresses, and duplicate entries;
- authorizations that would be denied: `resolver_behavior` needs the recursion
  fixture (a zone outside the tested zone), `ns_rate_limit` needs a rate-limit plan
  that fits the zone, and `dkim_key` needs exactly one `selector`;
- a fixture observation directory that is absolute or leaves the policy directory;
- rate-limit plans outside the CLI bounds: 1–16 query classes, 1–6 strictly
  increasing rates of at most 1,000 qps each, at least 2 queries per stage,
  stages of 500–50,000 ms, timeouts of 100–2,000 ms, and at most 4,096 sends
  and 300 seconds per run;
- files larger than 64 KiB.

Rate-limit query names without a trailing dot, and `@` for the apex, are placed
inside each authorized zone, so one plan can serve `example.com.` and several
`<label>.<tld>.` zones. An absolute name such as `example.com.` fits only that zone;
rate-limit checks for other zones are then denied and shown as blocked.

If the file changes outside the console while you edit, saving fails with a
conflict: reload and reapply your changes. The console writes the file in its own
layout, so **comments are not kept**. The version found on disk before the first
console save, and every saved version, are kept in `.history/` next to the policy
(latest 50), with an audit log in `.history/audit.jsonl`. To restore one, open
**Version history**, choose **Load into editor**, then review and save. Changing
the policy never runs a probe.

## Find and import zones

**Zone inventory** lists each active zone once, with its inventory sources and scheduling group.
Search by any part of a zone name (case-insensitive) across the entire inventory, not just
the current page. Select a zone name to edit its configuration.

Open **Import zones from CSV**, choose a manual source, and upload a UTF-8 CSV file
(maximum 64 KiB). Only `zone` is required. Separate multiple tags or expected
nameservers in a cell with semicolons:

```csv
zone,tags,expected_ns
<label>.ch.,regional;review,ns1.example.;ns2.example.
example.com.,global,
```

Imports add missing entries to the selected source. They do not update existing entries,
withdraw unlisted zones, change schedules, or run probes. IANA sources remain read-only.
Invalid rows and duplicate zone names within the file reject the whole import. If the
source has changed since the page loaded, reload the configuration before retrying.

## Configure a zone

1. Choose a **manual source** or the dedicated `admin` source. Add or edit a
   supported zone (`<label>.<tld>.`) with its tags and expected nameservers. IANA
   entries are read-only; a zone may still have scheduling configuration. Editing
   one source does not replace another. A later full `inventory apply` from the
   CLI still replaces that manual source's active set. Reload on a revision
   conflict instead of overwriting another operator's edit.
2. Create a group and choose its default interval for each recurring probe.
   Assign a zone to the group; each zone has at most one scheduling group.
   Group defaults apply to **current and future** members.
3. For each probe on a zone, choose **inherit**, an **interval override**, or
   **off**. For example, set RDAP weekly on the group, then override one member
   to daily. Removing its override makes that member follow the weekly default
   again. An explicit off stays off even if the group default changes.
4. Choose an exact, existing policy scope on the zone for any endpoint-based
   recurring check. A group can supply cadence, never an endpoint authorization.
   Authorizations come only from the [policy](#manage-the-authorization-policy).
   The one-time initial-check controls can submit transfer, resolver-behavior
   and rate-limit tasks only for exact scopes authorized by the current policy.
   They are operator-triggered, never run on inventory changes, and are not
   recurring. Rate-limit confirmation shows the configured send and time bounds.
   Only zones with an active manual inventory entry can be submitted. Each
   zone/probe pair is deduplicated to its first task; use the existing CLI with
   an explicit request key if a later rerun is needed.

Tasks are admitted to the existing PostgreSQL queue and still pass through the
scheduler, worker authorization checks, attempt budgets and result pipeline.
The console shows the run ID; use Grafana for results.

To request a routine check immediately, select a zone in **Zone inventory**, expand
the desired check under **Probe intervals**, and choose **Run now**. For a record
check, first select an authorized scope. The button queues one manual run even if
recurrence is off or paused; it does not save edits or move the next due time.
Repeat clicks for the same zone, check and scope return the same run ID while that
manual request is queued or running. After it finishes you can request a fresh run.

Intervals are fixed durations of **1 through 525,600 minutes** (365 days), not
cron expressions. Next-due times are UTC. A new enabled rule starts one period
in the future. Intervals describe desired cadence, not guaranteed throughput:
the existing worker, queue and daily attempt limits still apply. Missed periods
are not replayed. A recurring pause stops new recurring submissions, not tasks
already admitted, manual work or the IANA sweep.

## Operate and disable

There is a single local operator login and no default password. Rotate the login
by generating a new hash into a new file under `local-admin`, replacing the old
file and **recreating** the admin container to refresh its file mount and
invalidate sessions. To rotate the PostgreSQL credential, update the private
environment, rerun the `migrate` service with the admin override and recreate
the admin service. Keep the frontend and API on the same origin; the production
image serves both and does not require Node on the host.

To disable recurring work, **pause recurrence in the console first**. Stopping
the console alone intentionally leaves saved schedules in effect. Then stop
and remove only the `admin` service if desired. Neither disabling the UI nor
withdrawing an inventory entry requires deleting volumes or historical results.

For local development, install the Python web extras and locked transitive
dependencies with `pip install -r requirements-admin.lock` in the project
environment. From `web/admin`, `npm ci` followed by `npm run build` produces
`dist/`; `GDO_ADMIN_STATIC_DIR` selects its path when running FastAPI directly.
Bind Uvicorn to `127.0.0.1` with **one** worker; browser sessions are local to
that process. Use a disposable database for development and tests.
