ALTER TABLE key_sets DROP CONSTRAINT key_sets_state_check;
ALTER TABLE key_sets ADD CONSTRAINT key_sets_state_check CHECK (state IN ('active', 'used_up', 'expired', 'revoked', 'lost'));
