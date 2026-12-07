# orbyn-worker

The job runner and scheduled housekeeping. Each job kind has one handler (`email`, `delete_unused_request`, `service_key_retire`, and `zone_changed`, which runs behind the `NoPush` default until APNs/FCM providers exist; `handle` also accepts `noop`, and an unknown kind retries with backoff). On schedules, the runner deletes due accounts, prunes expired sign-in data and old account tombstones, purges expired record tombstones and deleted zones, and prunes finished and failed jobs.
