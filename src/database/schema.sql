-- IMSI Catcher database schema (SQLite 3.x)

-- Observed targets
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    imsi TEXT UNIQUE NOT NULL,
    msisdn TEXT,
    imei TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    sms_count INTEGER DEFAULT 0,
    call_count INTEGER DEFAULT 0,
    status TEXT DEFAULT 'active',
    priority INTEGER DEFAULT 0,
    category TEXT,
    notes TEXT,
    operator_notes TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now'))
);

-- Intercepted SMS
CREATE TABLE IF NOT EXISTS intercepted_sms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    direction TEXT NOT NULL,
    src_imsi TEXT,
    src_msisdn TEXT,
    dst_imsi TEXT,
    dst_msisdn TEXT,
    smsc_addr TEXT,
    tpdu_type TEXT,
    user_data TEXT,
    user_data_hex TEXT,
    pdu_raw TEXT,
    encoding TEXT DEFAULT 'GSM-7',
    concat_ref INTEGER DEFAULT 0,
    concat_max INTEGER DEFAULT 1,
    concat_seq INTEGER DEFAULT 1,
    location_area INTEGER,
    cell_id INTEGER,
    signal_strength INTEGER,
    flagged INTEGER DEFAULT 0,
    FOREIGN KEY (src_imsi) REFERENCES targets(imsi),
    FOREIGN KEY (dst_imsi) REFERENCES targets(imsi)
);

-- Sent SMS
CREATE TABLE IF NOT EXISTS sent_sms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    operator_id TEXT,
    operation_id INTEGER,
    dest_imsi TEXT NOT NULL,
    dest_msisdn TEXT,
    sender_msisdn TEXT,
    content TEXT NOT NULL,
    status TEXT DEFAULT 'pending',
    error_msg TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    sent_at TEXT,
    FOREIGN KEY (dest_imsi) REFERENCES targets(imsi),
    FOREIGN KEY (operation_id) REFERENCES operations(id)
);

-- Operations
CREATE TABLE IF NOT EXISTS operations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    operator_id TEXT NOT NULL,
    status TEXT DEFAULT 'active',
    start_time TEXT NOT NULL,
    end_time TEXT,
    target_imsis TEXT,
    config TEXT,
    notes TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

-- Audit log
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT (datetime('now')),
    operator_id TEXT,
    action TEXT NOT NULL,
    target_imsi TEXT,
    details TEXT,
    ip_address TEXT,
    user_agent TEXT
);

-- Operators
CREATE TABLE IF NOT EXISTS operators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'operator',
    unit TEXT,
    badge_number TEXT,
    active INTEGER DEFAULT 1,
    last_login TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

-- API sessions
CREATE TABLE IF NOT EXISTS api_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT UNIQUE NOT NULL,
    operator_id INTEGER NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL,
    ip_address TEXT,
    FOREIGN KEY (operator_id) REFERENCES operators(id)
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_targets_imsi ON targets(imsi);
CREATE INDEX IF NOT EXISTS idx_targets_status ON targets(status);
CREATE INDEX IF NOT EXISTS idx_targets_priority ON targets(priority);
CREATE INDEX IF NOT EXISTS idx_targets_last_seen ON targets(last_seen);

CREATE INDEX IF NOT EXISTS idx_sms_timestamp ON intercepted_sms(timestamp);
CREATE INDEX IF NOT EXISTS idx_sms_src_imsi ON intercepted_sms(src_imsi);
CREATE INDEX IF NOT EXISTS idx_sms_dst_imsi ON intercepted_sms(dst_imsi);
CREATE INDEX IF NOT EXISTS idx_sms_direction ON intercepted_sms(direction);
CREATE INDEX IF NOT EXISTS idx_sms_flagged ON intercepted_sms(flagged);

CREATE INDEX IF NOT EXISTS idx_sent_timestamp ON sent_sms(timestamp);
CREATE INDEX IF NOT EXISTS idx_sent_dest ON sent_sms(dest_imsi);
CREATE INDEX IF NOT EXISTS idx_sent_operation ON sent_sms(operation_id);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_operator ON audit_log(operator_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);

CREATE INDEX IF NOT EXISTS idx_operations_status ON operations(status);

-- Triggers

-- Auto-update updated_at on targets
CREATE TRIGGER IF NOT EXISTS targets_updated_at
AFTER UPDATE ON targets
BEGIN
    UPDATE targets SET updated_at = datetime('now') WHERE id = NEW.id;
END;

-- Auto-create target when new IMSI seen in SMS
CREATE TRIGGER IF NOT EXISTS auto_create_target_src
AFTER INSERT ON intercepted_sms
WHEN NEW.src_imsi IS NOT NULL AND NEW.src_imsi != ''
BEGIN
    INSERT OR IGNORE INTO targets (imsi, first_seen, last_seen)
    VALUES (NEW.src_imsi, NEW.timestamp, NEW.timestamp);

    UPDATE targets
    SET last_seen = NEW.timestamp, sms_count = sms_count + 1
    WHERE imsi = NEW.src_imsi;
END;

CREATE TRIGGER IF NOT EXISTS auto_create_target_dst
AFTER INSERT ON intercepted_sms
WHEN NEW.dst_imsi IS NOT NULL AND NEW.dst_imsi != ''
BEGIN
    INSERT OR IGNORE INTO targets (imsi, first_seen, last_seen)
    VALUES (NEW.dst_imsi, NEW.timestamp, NEW.timestamp);

    UPDATE targets
    SET last_seen = NEW.timestamp
    WHERE imsi = NEW.dst_imsi;
END;

-- Views

-- SMS with resolved target info
CREATE VIEW IF NOT EXISTS v_sms_enriched AS
SELECT
    s.*,
    t1.msisdn as src_msisdn_resolved,
    t1.category as src_category,
    t1.priority as src_priority,
    t2.msisdn as dst_msisdn_resolved,
    t2.category as dst_category,
    t2.priority as dst_priority
FROM intercepted_sms s
LEFT JOIN targets t1 ON s.src_imsi = t1.imsi
LEFT JOIN targets t2 ON s.dst_imsi = t2.imsi;

-- Daily statistics
CREATE VIEW IF NOT EXISTS v_daily_stats AS
SELECT
    DATE(timestamp) as date,
    COUNT(*) as total_sms,
    SUM(CASE WHEN direction = 'MO' THEN 1 ELSE 0 END) as mo_count,
    SUM(CASE WHEN direction = 'MT' THEN 1 ELSE 0 END) as mt_count,
    COUNT(DISTINCT src_imsi) as unique_senders,
    COUNT(DISTINCT dst_imsi) as unique_receivers
FROM intercepted_sms
GROUP BY DATE(timestamp)
ORDER BY date DESC;

-- Active targets (last 24h)
CREATE VIEW IF NOT EXISTS v_active_targets AS
SELECT *
FROM targets
WHERE datetime(last_seen) > datetime('now', '-24 hours')
ORDER BY last_seen DESC;

-- Top targets by SMS count
CREATE VIEW IF NOT EXISTS v_top_targets AS
SELECT
    imsi,
    msisdn,
    sms_count,
    priority,
    category,
    first_seen,
    last_seen
FROM targets
ORDER BY sms_count DESC
LIMIT 100;
