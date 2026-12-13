DROP TABLE IF EXISTS citizens;
CREATE TABLE citizens (
    national_id VARCHAR(20) PRIMARY KEY,
    password VARCHAR(100) NOT NULL,
    full_name VARCHAR(100) NOT NULL,
    status VARCHAR(20) NOT NULL,
    role VARCHAR(20) NOT NULL
);

CREATE ALIAS IF NOT EXISTS SLEEP AS 'int sleep(long ms) throws InterruptedException { Thread.sleep(ms); return 1; }';