-- separate database on purpose: `makseong` is dumped every night, and a deleted secret must not live on in a backup
CREATE TABLE IF NOT EXISTS secrets (
  id CHAR(22) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  kind ENUM('send','ask') NOT NULL,
  label VARCHAR(120) NULL,
  proof_hash CHAR(64) CHARACTER SET ascii NOT NULL,
  pub_hash CHAR(64) CHARACTER SET ascii NULL,
  data TEXT CHARACTER SET ascii NULL,
  created_at DATETIME NOT NULL,
  expires_at DATETIME NOT NULL,
  opened_at DATETIME NULL,
  views_left TINYINT UNSIGNED NOT NULL DEFAULT 1,
  views_total TINYINT UNSIGNED NOT NULL DEFAULT 1,
  pass_salt CHAR(22) CHARACTER SET ascii NULL,
  pass_hash CHAR(64) CHARACTER SET ascii NULL,
  pass_fails TINYINT UNSIGNED NOT NULL DEFAULT 0,
  status_hash CHAR(64) CHARACTER SET ascii NULL,
  ended ENUM('destroyed','locked') NULL,
  INDEX idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
