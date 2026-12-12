CREATE DATABASE IF NOT EXISTS blood_bank_db;
USE blood_bank_db;

-- 1. Users Table (For User Login & Registration)
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(100) UNIQUE NOT NULL,
    username VARCHAR(50) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 2. Blood Banks Table (For Admin Login & Blood Bank Details)
CREATE TABLE IF NOT EXISTS blood_banks (
    id INT AUTO_INCREMENT PRIMARY KEY,
    bank_name VARCHAR(100) NOT NULL,
    city VARCHAR(100) NOT NULL,
    contact VARCHAR(20) NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    username VARCHAR(50) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 3. Blood Inventory Table (Blood Details Form)
CREATE TABLE IF NOT EXISTS blood_inventory (
    unit_id VARCHAR(50) PRIMARY KEY,
    bank_id INT NOT NULL,
    blood_group VARCHAR(10) NOT NULL,
    available_quantity INT NOT NULL,
    collection_date DATE NOT NULL,
    expiry_date DATE NOT NULL,
    screening_status VARCHAR(30) NOT NULL,
    available_status VARCHAR(30) NOT NULL,
    FOREIGN KEY (bank_id) REFERENCES blood_banks(id) ON DELETE CASCADE
);

-- 4. User Blood Requests Table (Enter Details Form)
CREATE TABLE IF NOT EXISTS blood_requests (
    request_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    patient_name VARCHAR(100) NOT NULL,
    city VARCHAR(100) NOT NULL,
    contact VARCHAR(20) NOT NULL,
    blood_group VARCHAR(10) NOT NULL,
    units_required INT NOT NULL,
    availability_status VARCHAR(30) NOT NULL,
    request_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);