-- Update encrypted_data column to LONGTEXT to handle larger encrypted files
ALTER TABLE secure_files MODIFY COLUMN encrypted_data LONGTEXT;
