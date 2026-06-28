-- Create identity_cards table for storing encrypted identity documents
CREATE TABLE identity_cards (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    card_type VARCHAR(100) NOT NULL,
    card_name VARCHAR(255) NOT NULL,
    card_number VARCHAR(255),
    issue_date DATE,
    expiry_date DATE,
    issuing_authority VARCHAR(255),
    encrypted_notes TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_cards (user_id),
    INDEX idx_card_type (card_type),
    INDEX idx_expiry_date (expiry_date)
);
