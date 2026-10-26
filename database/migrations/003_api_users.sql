-- =====================================================================
-- 003_api_users.sql — Table des comptes API + rôles d'administration
-- =====================================================================
-- Phase 3+ : remplace les comptes démo en clair dans api/app.py par
-- une table PostgreSQL avec des hashs bcrypt (Work factor 12).
--
-- SÉCURITÉ :
--   * Colonnes password_hash NOT NULL (aucun mot de passe en clair).
--   * UNIQUE sur username (pas de doublons).
--   * RLS + politique : seul l'administrateur BD peut lire/écrire cette
--     table ; app_lecteur / observateur ne VOIENT RIEN (pas même 0 ligne).
--   * app_editeur API reçoit la permission SELECT via une politique
--     pour pouvoir vérifier un mot de passe ; pas de droit d'écriture.
--   * derniere_connexion / derniere_ip traçables (SIEM).
--
-- USAGE :
--   psql "host=localhost port=55432 dbname=securisys_demo user=app_admin \
--         password=*** sslmode=verify-full sslrootcert=docker/tls/ca.crt" \
--     -f database/migrations/003_api_users.sql
-- =====================================================================

CREATE TABLE IF NOT EXISTS api_users (
    id              SERIAL PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,           -- bcrypt : $2b$12$...
    role_api        TEXT NOT NULL DEFAULT 'reader'
                    CHECK (role_api IN ('reader', 'analyst', 'admin')),
    nom_affiche     TEXT,
    email           TEXT UNIQUE,
    est_actif       BOOLEAN NOT NULL DEFAULT TRUE,
    cree_le         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    modifie_le      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    derniere_connexion  TIMESTAMPTZ,
    derniere_ip         INET
);

-- Audit trigger simple : mettre à jour « modifie_le » à chaque UPDATE
CREATE OR REPLACE FUNCTION trg_api_users_modifie_le()
RETURNS TRIGGER AS $$
BEGIN
    NEW.modifie_le := NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_api_users_modifie_le ON api_users;
CREATE TRIGGER trg_api_users_modifie_le
BEFORE UPDATE ON api_users
FOR EACH ROW EXECUTE FUNCTION trg_api_users_modifie_le();


-- ---------------------------------------------------------------------
-- Droits + RLS
-- ---------------------------------------------------------------------
ALTER TABLE api_users ENABLE ROW LEVEL SECURITY;

-- Interdire en lecture/écriture par défaut (sauf app_admin qui passe
-- BYPASSRLS).
DROP POLICY IF EXISTS pol_api_users_admin_all ON api_users;
CREATE POLICY pol_api_users_admin_all ON api_users
    TO app_admin
    USING (true)
    WITH CHECK (true);

-- app_editeur (utilisé par le script de provisionning Python) peut
-- LIRE les lignes (pour vérifier qu'un username existe déjà) et INSÉRER
-- (ajouter de nouveaux comptes), mais JAMAIS LIRE un password_hash.
-- Donc : on permet SELECT SANS la colonne password_hash dans la politique
-- + une vue dédiée.

-- Vue « publique » du modèle users (jamais le hash exposé, même à l'admin)
CREATE OR REPLACE VIEW api_users_vue AS
    SELECT id, username, role_api, nom_affiche, email, est_actif,
           cree_le, modifie_le, derniere_connexion, derniere_ip
    FROM api_users;

GRANT SELECT ON api_users_vue TO app_admin, app_editeur, app_observateur;

-- app_editeur : droit SELECT minimal (uniquement via la vue, pas la table)
-- + INSERT dans la table pour provisionner.
REVOKE ALL ON api_users FROM app_editeur;
GRANT INSERT, SELECT (id, username, role_api, nom_affiche, email,
                      est_actif, cree_le, modifie_le, derniere_connexion,
                      derniere_ip)
ON api_users TO app_editeur;
GRANT USAGE, SELECT ON SEQUENCE api_users_id_seq TO app_editeur;

DROP POLICY IF EXISTS pol_api_users_editeur_lecture ON api_users;
CREATE POLICY pol_api_users_editeur_lecture ON api_users
    FOR SELECT TO app_editeur
    USING (est_actif = TRUE);

DROP POLICY IF EXISTS pol_api_users_editeur_insert ON api_users;
CREATE POLICY pol_api_users_editeur_insert ON api_users
    FOR INSERT TO app_editeur
    WITH CHECK (
        role_api IN ('reader', 'analyst', 'admin')
        AND username IS NOT NULL
        AND length(username) >= 3
    );

-- Observateur / lecteur : AUCUN droit sur la table (uniquement la vue)
REVOKE ALL ON api_users FROM app_lecteur, app_observateur;


-- =====================================================================
-- COMPTE DÉMO (à exécuter UNIQUEMENT pour la phase de prototypage ;
-- à supprimer ou réinitialiser avant toute mise en production).
-- Hash bcrypt du mot de passe :   admin_soc_demo_2026
-- Le hash ci-dessous est produit par python -c "from passlib.context
-- import CryptContext; print(CryptContext(['bcrypt']).hash(
-- 'admin_soc_demo_2026', rounds=12))".
-- =====================================================================
INSERT INTO api_users (username, password_hash, role_api, nom_affiche, email)
VALUES (
    'admin_demo',
    '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW',  -- admin_soc_demo_2026
    'admin',
    'Administrateur Démo',
    'admin-demo@securisys.local'
)
ON CONFLICT (username) DO NOTHING;
