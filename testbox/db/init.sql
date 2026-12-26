-- RSMap testbox seed. Applied to a private, throwaway MariaDB instance that
-- binds 127.0.0.1 only. The webapp user is deliberately over-privileged
-- (ALL ON *.*) so that `--users` (reads mysql.user) works against this box.
-- AUTHORIZED LOCAL TESTING ONLY.

DROP DATABASE IF EXISTS shopdb;
DROP DATABASE IF EXISTS blogdb;
CREATE DATABASE shopdb;
CREATE DATABASE blogdb;

USE shopdb;

CREATE TABLE users (
  id       INT PRIMARY KEY,
  username VARCHAR(64) NOT NULL,
  bio      TEXT NULL
);
-- Row 2 has a NULL bio on purpose: exercises the dump NULL sentinel + split_row.
INSERT INTO users (id, username, bio) VALUES
  (1, 'alice', 'Alice in marketing'),
  (2, 'bob',   NULL),
  (3, 'carol', 'Carol loves databases'),
  (4, 'dave',  'dave@example.com');

CREATE TABLE products (
  id    INT PRIMARY KEY,
  name  VARCHAR(64) NOT NULL,
  price DECIMAL(8,2) NOT NULL
);
INSERT INTO products (id, name, price) VALUES
  (1, 'Widget', 9.99),
  (2, 'Gadget', 19.95),
  (3, 'Gizmo',  4.50);

CREATE TABLE secrets (
  id     INT PRIMARY KEY,
  name   VARCHAR(32) NOT NULL,
  secret VARCHAR(64) NOT NULL
);
INSERT INTO secrets (id, name, secret) VALUES
  (1, 'flag', 'RSMAP{p4rity_pr0v3n}');

USE blogdb;
CREATE TABLE posts (
  id    INT PRIMARY KEY,
  title VARCHAR(128) NOT NULL
);
INSERT INTO posts (id, title) VALUES
  (1, 'Hello World'),
  (2, 'Second Post');

-- App user (used by vuln_app.py over TCP) + a couple of extra accounts so
-- `--users` returns a known, non-trivial set.
CREATE USER IF NOT EXISTS 'webapp'@'localhost' IDENTIFIED BY 'webapp';
CREATE USER IF NOT EXISTS 'webapp'@'127.0.0.1' IDENTIFIED BY 'webapp';
CREATE USER IF NOT EXISTS 'alice_db'@'localhost' IDENTIFIED BY 'x';
CREATE USER IF NOT EXISTS 'bob_db'@'%'          IDENTIFIED BY 'x';
GRANT ALL PRIVILEGES ON *.* TO 'webapp'@'localhost' WITH GRANT OPTION;
GRANT ALL PRIVILEGES ON *.* TO 'webapp'@'127.0.0.1' WITH GRANT OPTION;
FLUSH PRIVILEGES;
