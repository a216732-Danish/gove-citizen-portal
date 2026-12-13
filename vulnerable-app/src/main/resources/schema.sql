CREATE ALIAS IF NOT EXISTS SLEEP FOR "java.lang.Thread.sleep(long)";

DROP TABLE IF EXISTS citizens;
CREATE TABLE citizens (
    national_id VARCHAR(20) PRIMARY KEY,
    password VARCHAR(100) NOT NULL,
    full_name VARCHAR(100) NOT NULL,
    status VARCHAR(20) NOT NULL,
    role VARCHAR(20) NOT NULL
);