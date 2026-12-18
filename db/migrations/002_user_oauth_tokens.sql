-- 002_user_oauth_tokens.sql
-- Store encrypted GitHub OAuth access tokens separately from public user columns

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS encrypted_github_token TEXT;
