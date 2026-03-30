-- Create DB (run this in MySQL)
CREATE DATABASE IF NOT EXISTS qr_auth;
USE qr_auth;

-- Users table
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) NOT NULL UNIQUE,
  email VARCHAR(100) NOT NULL UNIQUE,
  password VARCHAR(255) NOT NULL,
  qr_token TEXT NULL,
  token_expiry DATETIME NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_users_token_expiry ON users (token_expiry);

-- Login history (QR login events)
CREATE TABLE IF NOT EXISTS login_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(100) NOT NULL,
  login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_login_logs_username ON login_logs (username);
CREATE INDEX idx_login_logs_time ON login_logs (login_time);
