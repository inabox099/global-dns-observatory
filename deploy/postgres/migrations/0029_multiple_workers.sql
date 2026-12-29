-- One heartbeat row per running core worker, so several workers can share the task queue.
ALTER TABLE observatory.worker_state DROP CONSTRAINT worker_state_pkey;
ALTER TABLE observatory.worker_state DROP COLUMN singleton;
ALTER TABLE observatory.worker_state ADD PRIMARY KEY (startup_id);
