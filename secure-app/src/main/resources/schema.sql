CREATE TABLE citizens (
    id INT AUTO_INCREMENT PRIMARY KEY,
    national_id VARCHAR(20) NOT NULL,
    full_name VARCHAR(100) NOT NULL,
    status VARCHAR(30) NOT NULL,
    password VARCHAR(100) NOT NULL,
    role VARCHAR(20) NOT NULL
);