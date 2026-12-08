---
name: db-schema
description: Enforce normalized Config DB design vs speed-optimized Requests DB design, migrations, and host-json-format.md sync.
---

# Database & Schema Workflow

1. Identify which database is affected before designing tables or queries:
   - **Configuration DB (`cmddy.db`)**: Must be strictly normalized. Use separate entity/lookup tables, explicit `FOREIGN KEY` constraints (`PRAGMA foreign_keys = ON`), and `JOIN` queries rather than copying or snapshotting config fields across tables.
   - **Requests DB (`requests.db`)**: Optimize for write throughput and fast aggregation (denormalized columns, batched inserts, `WAL` mode, composite indexes aligned with query filters).
2. Store runtime flags and operational limits (`installed`, snapshot retention) in the `app_state` table, never in `config.yaml`.
3. Create a numbered migration file and ensure pre-migration backup logic covers the change.
4. If host, route, or import/export fields change, update `docs/host-json-format.md` in the same commit series.
