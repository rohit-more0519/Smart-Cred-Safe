-- Add image storage columns to identity_cards table
ALTER TABLE identity_cards 
ADD COLUMN card_image_type VARCHAR(100),
ADD COLUMN encrypted_card_image LONGTEXT;

-- Add encrypted card number column (if not exists)
ALTER TABLE identity_cards 
ADD COLUMN encrypted_card_number TEXT;
