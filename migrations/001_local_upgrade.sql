-- Upgrade for the OLD cyber_awareness_portal.sql dump so it matches server.js.
-- Safe to run more than once. Works on MariaDB (XAMPP). Run it in phpMyAdmin: select the
-- cyber_awareness_portal database, open the SQL tab, paste, Go.

-- 1) Threat Desk fields on modules (needed by the admin "import threat desk" feature)
ALTER TABLE modules
  ADD COLUMN IF NOT EXISTS cat           VARCHAR(16)  NOT NULL DEFAULT 'cyber',
  ADD COLUMN IF NOT EXISTS status        VARCHAR(16)  NOT NULL DEFAULT 'past',
  ADD COLUMN IF NOT EXISTS region        VARCHAR(100) NOT NULL DEFAULT 'New Zealand',
  ADD COLUMN IF NOT EXISTS period        VARCHAR(100) NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS event_date    DATE         NULL,
  ADD COLUMN IF NOT EXISTS headline      TEXT         NULL,
  ADD COLUMN IF NOT EXISTS summary       MEDIUMTEXT   NULL,
  ADD COLUMN IF NOT EXISTS why           TEXT         NULL,
  ADD COLUMN IF NOT EXISTS facts_json    LONGTEXT     NULL,
  ADD COLUMN IF NOT EXISTS timeline_json LONGTEXT     NULL,
  ADD COLUMN IF NOT EXISTS actions_json  LONGTEXT     NULL,
  ADD COLUMN IF NOT EXISTS sources_json  LONGTEXT     NULL,
  ADD COLUMN IF NOT EXISTS checked_date  DATE         NULL;

-- 2) Password reset codes (needed by "forgot password")
CREATE TABLE IF NOT EXISTS password_resets (
  email       VARCHAR(255)     NOT NULL,
  code_hash   VARCHAR(255)     NOT NULL,
  attempts    TINYINT UNSIGNED NOT NULL DEFAULT 0,
  expires_at  DATETIME         NOT NULL,
  created_at  TIMESTAMP        NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
-- The sessions table is created automatically by the server on first start.
