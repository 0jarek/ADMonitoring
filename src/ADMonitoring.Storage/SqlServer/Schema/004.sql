-- 4: certyfikaty do logowania w katalogu zgłaszane przez agenta (bez kluczy prywatnych)
ALTER TABLE agent_status ADD certificates nvarchar(max) NULL;
