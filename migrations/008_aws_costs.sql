-- AWS account costs from Cost Explorer (monthly, per service and record type).
CREATE TABLE cost_lines (
    month TEXT NOT NULL,            -- YYYY-MM
    service TEXT NOT NULL,
    record_type TEXT NOT NULL,      -- Usage, Tax, Credit, Refund, ...
    amount REAL NOT NULL,
    unit TEXT NOT NULL DEFAULT 'USD',
    PRIMARY KEY(month, service, record_type)
) WITHOUT ROWID;

-- The usage types behind each service's cost (drill-down).
CREATE TABLE cost_usage (
    month TEXT NOT NULL,
    service TEXT NOT NULL,
    usage_type TEXT NOT NULL,
    amount REAL NOT NULL,
    PRIMARY KEY(month, service, usage_type)
) WITHOUT ROWID;

CREATE TABLE cost_months (
    month TEXT PRIMARY KEY,
    estimated INTEGER NOT NULL DEFAULT 0,
    forecast REAL,                  -- forecast month total (current month only)
    fetched_at TEXT NOT NULL
);

-- Official MNB rates: HUF per one unit of currency, valid from rate_date.
CREATE TABLE exchange_rates (
    currency TEXT NOT NULL,
    rate_date TEXT NOT NULL,        -- YYYY-MM-DD
    rate REAL NOT NULL,
    PRIMARY KEY(currency, rate_date)
) WITHOUT ROWID;

-- Last Cost Explorer refresh, kept across restarts so a redeploy does not
-- trigger new billed requests.
CREATE TABLE cost_refresh (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    attempted_at TEXT NOT NULL,
    succeeded_at TEXT,
    error TEXT NOT NULL DEFAULT '',
    requests INTEGER NOT NULL DEFAULT 0
);

-- Monthly budget emails already sent (one per month and level).
CREATE TABLE cost_budget_notices (
    month TEXT NOT NULL,
    level TEXT NOT NULL CHECK(level IN ('forecast', 'exceeded')),
    amount REAL NOT NULL,
    budget REAL NOT NULL,
    sent_at TEXT NOT NULL,
    PRIMARY KEY(month, level)
);
