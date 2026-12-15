"""Database schema initialization, separated from connection management."""

import sqlite3

import structlog

logger = structlog.get_logger("agentguard.db.schema")


def _repair_legacy_approval_table(cur, conn, postgres):
    """`approval_requests` doit avoir la colonne `id` (schéma des routes /api/approvals).

    Si la table existe avec un autre schéma (ex. `approval_id`, laissé par l'ancien module
    approvals.py), CREATE TABLE IF NOT EXISTS ne la corrige pas et /api/approvals renvoie
    « column "id" does not exist » (HTTP 500). On la RENOMME (données conservées) pour que
    la bonne table soit recréée juste après."""
    import time as _time

    if postgres:
        cur.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = 'approval_requests' AND table_schema = current_schema()"
        )
        cols = {r[0] for r in cur.fetchall()}
    else:
        cur.execute("PRAGMA table_info(approval_requests)")
        cols = {r[1] for r in cur.fetchall()}
    if not cols or "id" in cols:
        return
    legacy = "approval_requests_legacy_" + _time.strftime("%Y%m%d%H%M%S")
    cur.execute(f"ALTER TABLE approval_requests RENAME TO {legacy}")
    if postgres:
        cur.execute(
            f"ALTER INDEX IF EXISTS approval_requests_pkey RENAME TO {legacy}_pkey"
        )
    for idx in ("idx_approval_status", "idx_approval_org"):
        cur.execute(f"DROP INDEX IF EXISTS {idx}")
    conn.commit()
    logger.warning(
        "approval_requests_legacy_schema_renamed",
        legacy_table=legacy,
        columns=sorted(cols),
    )




def init_db():
    from collector.db import (
        _get_db_path,
        _migrate_api_keys_table,
        get_pg_conn,
        is_postgres,
    )
    if is_postgres():
        conn = get_pg_conn()
        cur = conn.cursor()
        cur.execute("SELECT pg_advisory_lock(727271)")
        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS spans (
                    id SERIAL PRIMARY KEY,
                    trace_id TEXT,
                    span_id TEXT,
                    span_type TEXT,
                    timestamp DOUBLE PRECISION,
                    latency_ms DOUBLE PRECISION,
                    input_data JSONB,
                    output_data JSONB,
                    security_checks JSONB,
                    blocked BOOLEAN DEFAULT FALSE,
                    block_reason TEXT,
                    cost_usd DOUBLE PRECISION DEFAULT 0.0,
                    input_tokens BIGINT DEFAULT 0,
                    output_tokens BIGINT DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    detection_layer TEXT,
                    ml_score DOUBLE PRECISION,
                    llm_score DOUBLE PRECISION,
                    llm_reason TEXT,
                    org_id TEXT DEFAULT 'default',
                    model TEXT
                )
            """)
            for idx in [
                "CREATE INDEX IF NOT EXISTS idx_trace_pg ON spans(trace_id)",
                "CREATE INDEX IF NOT EXISTS idx_created_pg ON spans(created_at)",
                "CREATE INDEX IF NOT EXISTS idx_blocked_pg ON spans(blocked)",
                "CREATE INDEX IF NOT EXISTS idx_detection_layer_pg ON spans(detection_layer)",
                "CREATE INDEX IF NOT EXISTS idx_llm_score_pg ON spans(llm_score)",
                "CREATE INDEX IF NOT EXISTS idx_org_pg ON spans(org_id)",
                "CREATE INDEX IF NOT EXISTS idx_audit_pg ON spans(org_id, created_at DESC)",
                "CREATE INDEX IF NOT EXISTS idx_cost_pg ON spans(cost_usd)",
            ]:
                cur.execute(idx)

            for col, dtype in [
                ("org_id", "TEXT DEFAULT 'default'"),
                ("model", "TEXT"),
                ("input_tokens", "BIGINT DEFAULT 0"),
                ("output_tokens", "BIGINT DEFAULT 0"),
                ("agent_id", "TEXT"),
            ]:
                try:
                    cur.execute(
                        f"ALTER TABLE spans ADD COLUMN IF NOT EXISTS {col} {dtype}"
                    )
                except Exception:
                    conn.rollback()

            _repair_legacy_approval_table(cur, conn, True)

            # Table pour les demandes d'approbation humaine (HITL)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS approval_requests (
                    id TEXT PRIMARY KEY,
                    org_id TEXT DEFAULT 'default',
                    agent_id TEXT,
                    tool_name TEXT,
                    params JSONB,
                    reason TEXT,
                    status TEXT DEFAULT 'pending',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    resolved_at TIMESTAMP NULL,
                    resolved_by TEXT NULL
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_status ON approval_requests(status)"
            )
            conn.commit()

            # MIGRATION : `CREATE TABLE IF NOT EXISTS` ne modifie jamais une table
            # existante. La table créée le 18/09 n'avait pas `org_id` -> toutes les
            # requêtes filtrées par org échouaient en HTTP 500 en production.
            for col, dtype in [
                ("org_id", "TEXT DEFAULT 'default'"),
                ("agent_id", "TEXT"),
                ("tool_name", "TEXT"),
                ("params", "JSONB"),
                ("reason", "TEXT"),
                ("status", "TEXT DEFAULT 'pending'"),
                ("created_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
                ("resolved_at", "TIMESTAMP"),
                ("resolved_by", "TEXT"),
                ("consumed_at", "TIMESTAMP"),  # approbation à USAGE UNIQUE
            ]:
                cur.execute(
                    f"ALTER TABLE approval_requests ADD COLUMN IF NOT EXISTS {col} {dtype}"
                )
            cur.execute(
                "UPDATE approval_requests SET org_id = 'default' WHERE org_id IS NULL"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_org ON approval_requests(org_id, status)"
            )
            conn.commit()

            # Registre des agents connectés (kill switch depuis le dashboard)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS connected_agents (
                    org_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    name TEXT,
                    status TEXT NOT NULL DEFAULT 'connected',
                    sdk_version TEXT,
                    first_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    disconnected_at TIMESTAMP NULL,
                    disconnected_by TEXT NULL,
                    PRIMARY KEY (org_id, agent_id)
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_spans_agent ON spans(org_id, agent_id)"
            )
            cur.execute("""
                CREATE TABLE IF NOT EXISTS user_api_keys (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    active BOOLEAN DEFAULT TRUE,
                    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                )
            """)

            conn.commit()
        finally:
            cur.execute("SELECT pg_advisory_unlock(727271)")
            conn.close()
    else:
        db_path = _get_db_path()
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA foreign_keys = ON")
        c = conn.cursor()
        try:
            c.execute("""
                CREATE TABLE IF NOT EXISTS spans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trace_id TEXT,
                    span_id TEXT,
                    span_type TEXT,
                    timestamp REAL,
                    latency_ms REAL,
                    input_data TEXT,
                    output_data TEXT,
                    security_checks TEXT,
                    blocked INTEGER,
                    block_reason TEXT,
                    cost_usd REAL,
                    input_tokens INTEGER DEFAULT 0,
                    output_tokens INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    detection_layer TEXT,
                    ml_score REAL,
                    llm_score REAL,
                    llm_reason TEXT,
                    org_id TEXT DEFAULT 'default',
                    model TEXT
                )
            """)
            for idx in [
                "CREATE INDEX IF NOT EXISTS idx_trace ON spans(trace_id)",
                "CREATE INDEX IF NOT EXISTS idx_created ON spans(created_at)",
                "CREATE INDEX IF NOT EXISTS idx_blocked ON spans(blocked)",
                "CREATE INDEX IF NOT EXISTS idx_detection_layer ON spans(detection_layer)",
                "CREATE INDEX IF NOT EXISTS idx_llm_score ON spans(llm_score)",
                "CREATE INDEX IF NOT EXISTS idx_org ON spans(org_id)",
                "CREATE INDEX IF NOT EXISTS idx_audit ON spans(org_id, created_at)",
                "CREATE INDEX IF NOT EXISTS idx_cost ON spans(cost_usd)",
            ]:
                try:
                    c.execute(idx)
                except sqlite3.OperationalError:
                    pass

            for col, dtype in [
                ("org_id", "TEXT DEFAULT 'default'"),
                ("model", "TEXT"),
                ("input_tokens", "INTEGER DEFAULT 0"),
                ("output_tokens", "INTEGER DEFAULT 0"),
                ("agent_id", "TEXT"),
            ]:
                try:
                    c.execute(f"ALTER TABLE spans ADD COLUMN {col} {dtype}")
                except sqlite3.OperationalError:
                    pass

            _repair_legacy_approval_table(c, conn, False)

            # Table pour les demandes d'approbation humaine (HITL)
            c.execute("""
                CREATE TABLE IF NOT EXISTS approval_requests (
                    id TEXT PRIMARY KEY,
                    org_id TEXT DEFAULT 'default',
                    agent_id TEXT,
                    tool_name TEXT,
                    params TEXT,
                    reason TEXT,
                    status TEXT DEFAULT 'pending',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    resolved_at TIMESTAMP NULL,
                    resolved_by TEXT NULL
                )
            """)
            try:
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_approval_status ON approval_requests(status)"
                )
            except sqlite3.OperationalError:
                pass

            # MIGRATION (voir bloc PostgreSQL) : ajouter les colonnes manquantes
            existing = {
                row[1]
                for row in c.execute("PRAGMA table_info(approval_requests)").fetchall()
            }
            for col, dtype in [
                ("org_id", "TEXT DEFAULT 'default'"),
                ("agent_id", "TEXT"),
                ("tool_name", "TEXT"),
                ("params", "TEXT"),
                ("reason", "TEXT"),
                ("status", "TEXT DEFAULT 'pending'"),
                ("created_at", "TIMESTAMP"),
                ("resolved_at", "TIMESTAMP"),
                ("resolved_by", "TEXT"),
                ("consumed_at", "TIMESTAMP"),  # approbation à USAGE UNIQUE
            ]:
                if col not in existing:
                    c.execute(f"ALTER TABLE approval_requests ADD COLUMN {col} {dtype}")
            c.execute(
                "UPDATE approval_requests SET org_id = 'default' WHERE org_id IS NULL"
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_org ON approval_requests(org_id, status)"
            )

            c.execute("""
                CREATE TABLE IF NOT EXISTS connected_agents (
                    org_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    name TEXT,
                    status TEXT NOT NULL DEFAULT 'connected',
                    sdk_version TEXT,
                    first_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    disconnected_at TIMESTAMP NULL,
                    disconnected_by TEXT NULL,
                    PRIMARY KEY (org_id, agent_id)
                )
            """)
            c.execute("""
                CREATE TABLE IF NOT EXISTS user_api_keys (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    active INTEGER DEFAULT 1,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            """)
            try:
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_spans_agent ON spans(org_id, agent_id)"
                )
            except sqlite3.OperationalError:
                pass

            conn.commit()
        finally:
            conn.close()

    _migrate_api_keys_table()

    try:
        init_identity_tables()
    except Exception as e:
        logger.warning("identity_tables_init_failed", error=str(e))

    if is_postgres():
        conn = get_pg_conn()
        cur = conn.cursor()
        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS magic_link_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                    expires_at TIMESTAMP NOT NULL,
                    used_at TIMESTAMP NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    requested_ip TEXT
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_magic_link_user_pg ON magic_link_tokens(user_id)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_magic_link_expiry_pg ON magic_link_tokens(expires_at)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_magic_link_active_pg ON magic_link_tokens(user_id, used_at, expires_at)"
            )
            conn.commit()
        finally:
            conn.close()
    else:
        db_path = _get_db_path()
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA foreign_keys = ON")
        c = conn.cursor()
        try:
            c.execute("""
                CREATE TABLE IF NOT EXISTS magic_link_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at TIMESTAMP NOT NULL,
                    used_at TIMESTAMP NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    requested_ip TEXT,
                    FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
                )
            """)
            try:
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_magic_link_user ON magic_link_tokens(user_id)"
                )
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_magic_link_expiry ON magic_link_tokens(expires_at)"
                )
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_magic_link_active ON magic_link_tokens(user_id, used_at, expires_at)"
                )
            except sqlite3.OperationalError:
                pass
            conn.commit()
        finally:
            conn.close()

    logger.info("database_initialization_completed")


# ═══════════════════════════════════════════════════════════════
# IDENTITY TABLES
# ═══════════════════════════════════════════════════════════════




def init_identity_tables():
    from collector.db import _get_db_path, get_pg_conn, is_postgres
    if is_postgres():
        conn = get_pg_conn()
        cur = conn.cursor()
        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    active BOOLEAN DEFAULT TRUE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS orgs (
                    org_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                    name TEXT NOT NULL,
                    active BOOLEAN DEFAULT TRUE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL REFERENCES orgs(org_id),
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                    email TEXT NOT NULL,
                    display_name TEXT,
                    role TEXT NOT NULL DEFAULT 'viewer',
                    active BOOLEAN DEFAULT TRUE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL REFERENCES orgs(org_id),
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                    name TEXT NOT NULL,
                    description TEXT,
                    key_hash TEXT UNIQUE NOT NULL,
                    key_prefix TEXT,
                    max_budget_per_day DOUBLE PRECISION DEFAULT 100.0,
                    active BOOLEAN DEFAULT TRUE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen_at TIMESTAMP
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS identity_events (
                    event_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    org_id TEXT,
                    actor_user_id TEXT,
                    actor_agent_id TEXT,
                    event_type TEXT NOT NULL,
                    resource_type TEXT,
                    resource_id TEXT,
                    action TEXT NOT NULL,
                    details JSONB,
                    ip_address TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_identity_events_tenant ON identity_events(tenant_id)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_identity_events_created ON identity_events(created_at)"
            )

            # --- Agent Control Room : sessions / events (v1, cf. migration_001) ---
            cur.execute("""
                CREATE TABLE IF NOT EXISTS agent_sessions (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    ended_at TIMESTAMP,
                    status TEXT NOT NULL DEFAULT 'running',
                    current_task TEXT,
                    current_objective TEXT,
                    model TEXT,
                    environment TEXT NOT NULL DEFAULT 'production',
                    policy_version TEXT,
                    risk_level TEXT NOT NULL DEFAULT 'low',
                    last_event_id TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_sessions_org_agent ON agent_sessions(org_id, agent_id)"
            )
            cur.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    org_id TEXT NOT NULL,
                    sequence_no BIGINT NOT NULL,
                    "timestamp" TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    actor TEXT NOT NULL,
                    type TEXT NOT NULL,
                    tool_name TEXT,
                    arguments JSONB,
                    arguments_sanitized JSONB,
                    result JSONB,
                    policy_chain JSONB,
                    risk_score DOUBLE PRECISION,
                    risk_contributors JSONB,
                    taint_level TEXT,
                    decision TEXT,
                    reason TEXT,
                    prev_event_id TEXT,
                    next_event_id TEXT,
                    signature TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_session_seq ON events(session_id, sequence_no)"
            )
            cur.execute(
                'CREATE INDEX IF NOT EXISTS idx_events_org_agent_ts ON events(org_id, agent_id, "timestamp")'
            )
            conn.commit()
        finally:
            conn.close()
    else:
        db_path = _get_db_path()
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA foreign_keys = ON")
        c = conn.cursor()
        try:
            c.execute("""
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    active INTEGER DEFAULT 1,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            c.execute("""
                CREATE TABLE IF NOT EXISTS orgs (
                    org_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                    name TEXT NOT NULL,
                    active INTEGER DEFAULT 1,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            c.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL REFERENCES orgs(org_id),
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                    email TEXT NOT NULL,
                    display_name TEXT,
                    role TEXT NOT NULL DEFAULT 'viewer',
                    active INTEGER DEFAULT 1,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            c.execute("""
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL REFERENCES orgs(org_id),
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                    name TEXT NOT NULL,
                    description TEXT,
                    key_hash TEXT UNIQUE NOT NULL,
                    key_prefix TEXT,
                    max_budget_per_day REAL DEFAULT 100.0,
                    active INTEGER DEFAULT 1,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen_at TIMESTAMP
                )
            """)
            c.execute("""
                CREATE TABLE IF NOT EXISTS identity_events (
                    event_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    org_id TEXT,
                    actor_user_id TEXT,
                    actor_agent_id TEXT,
                    event_type TEXT NOT NULL,
                    resource_type TEXT,
                    resource_id TEXT,
                    action TEXT NOT NULL,
                    details TEXT,
                    ip_address TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            try:
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_identity_events_tenant ON identity_events(tenant_id)"
                )
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_identity_events_created ON identity_events(created_at)"
                )
            except sqlite3.OperationalError:
                pass

            # --- Agent Control Room : sessions / events (v1, cf. migration_001) ---
            c.execute("""
                CREATE TABLE IF NOT EXISTS agent_sessions (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    ended_at TIMESTAMP,
                    status TEXT NOT NULL DEFAULT 'running',
                    current_task TEXT,
                    current_objective TEXT,
                    model TEXT,
                    environment TEXT NOT NULL DEFAULT 'production',
                    policy_version TEXT,
                    risk_level TEXT NOT NULL DEFAULT 'low',
                    last_event_id TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            c.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    org_id TEXT NOT NULL,
                    sequence_no INTEGER NOT NULL,
                    "timestamp" TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    actor TEXT NOT NULL,
                    type TEXT NOT NULL,
                    tool_name TEXT,
                    arguments TEXT,
                    arguments_sanitized TEXT,
                    result TEXT,
                    policy_chain TEXT,
                    risk_score REAL,
                    risk_contributors TEXT,
                    taint_level TEXT,
                    decision TEXT,
                    reason TEXT,
                    prev_event_id TEXT,
                    next_event_id TEXT,
                    signature TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            try:
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_agent_sessions_org_agent ON agent_sessions(org_id, agent_id)"
                )
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_events_session_seq ON events(session_id, sequence_no)"
                )
                c.execute(
                    'CREATE INDEX IF NOT EXISTS idx_events_org_agent_ts ON events(org_id, agent_id, "timestamp")'
                )
            except sqlite3.OperationalError:
                pass
            conn.commit()
        finally:
            conn.close()


# ═══════════════════════════════════════════════════════════════
# AGENT KEY RESOLUTION
# ═══════════════════════════════════════════════════════════════


