/* =====================================================
    SYSTÈME D’ALERTE EMAIL AUTOMATIQUE
   Alerte lors du blocage d’un utilisateur
===================================================== */

-------------------------------------------------------
-- 1 Fonction d’envoi email via sendmail
-------------------------------------------------------

CREATE OR REPLACE FUNCTION send_security_alert(
    blocked_user TEXT,
    action_count INTEGER
)
RETURNS VOID AS $$
DECLARE
    subject TEXT;
    body TEXT;
    cmd TEXT;
BEGIN

    subject := 'ALERTE SECURITE - Compte Bloqué';
    
    body := 'ALERTE SECURITE DETECTEE

Utilisateur bloqué : ' || blocked_user || '
Nombre d actions suspectes : ' || action_count || '
Date : ' || NOW() || '

Veuillez verifier immediatement.
';

    -- Commande shell sendmail
    cmd := format(
        $$echo "Subject: %s
To: admin@ecole.com
From: serveur@ecole.com

%s" | sendmail -t$$,
        subject,
        body
    );

    -- Exécution commande système
    PERFORM pg_catalog.pg_sleep(0); -- sécurité minimale
    EXECUTE 'COPY (SELECT 1) TO PROGRAM ' || quote_literal(cmd);

END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-------------------------------------------------------
-- 2 Modification fonction de blocage
-------------------------------------------------------

CREATE OR REPLACE FUNCTION detect_and_block_user()
RETURNS TRIGGER AS $$
DECLARE
    max_actions INTEGER := 5;
    time_window INTERVAL := '2 minutes';
    action_count INTEGER;
BEGIN

    SELECT COUNT(*) INTO action_count
    FROM audit_log
    WHERE username = NEW.username
    AND date_action >= NOW() - time_window;

    IF action_count >= max_actions THEN
        
        EXECUTE format('ALTER ROLE %I NOLOGIN;', NEW.username);

        INSERT INTO security_monitor(username, tentative_count, blocked)
        VALUES (NEW.username, action_count, TRUE)
        ON CONFLICT (username)
        DO UPDATE SET 
            tentative_count = action_count,
            blocked = TRUE,
            last_activity = NOW();

        --  ENVOI EMAIL AUTOMATIQUE
        PERFORM send_security_alert(NEW.username, action_count);

    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 3 Vérification configuration
-------------------------------------------------------

-- Tester manuellement
-- SELECT send_security_alert('test_user', 6);
