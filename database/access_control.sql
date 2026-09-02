-- =====================================================================
--  access_control.sql
--  Plateforme de sécurisation d'entreprise — Prototype
--  Phase 1, Étape 1 : Rôles, privilèges et Row Level Security (RLS)
--  ---------------------------------------------------------------------
--  Objectifs :
--    1. Appliquer le principe du MOINDRE PRIVILÈGE (droits minimaux) ;
--    2. Cloisonner les données par département / propriétaire via RLS ;
--    3. Rendre le journal d'événements « append-only ».
--
--  > DOIT être exécuté APRÈS database/schema.sql.
--  Lancement : psql -U postgres -d securisys_demo -f database/access_control.sql
--
--  CONCEPT CLÉ — contexte applicatif transporté en session :
--  L'application (Python) se connecte avec un rôle applicatif puis pose
--  deux variables de session avant chaque requête :
--
--      SET app.utilisateur_id = '42';
--      SET app.departement    = 'FINANCES';
--
--  Les politiques RLS s'appuient sur ces variables via deux fonctions
--  utilitaires (current_utilisateur_id() / current_departement()).
--  En production, ces valeurs proviendraient de claims JWT signés ou de
--  rôles techniques dédiés (patterns « thin » / « gatekeeper ») — hors
--  périmètre d'un prototype.
--
--  RÔLES créés :
--    app_admin        : administration complète (type DBA sécurité)
--    app_editeur      : CRUD limité à ses lignes / son département
--    app_lecteur      : lecture seule filtrée + colonnes RH masquées
--    app_observateur  : lecture du journal only (SIEM / dashboard)
--
--  NB : les mots de passe ci-dessous sont des valeurs DE DÉMONSTRATION,
--  à remplacer par des mots de passe forts dans un environnement réel.
-- =====================================================================


BEGIN;

-- =====================================================================
--  0. NETTOYAGE =========================================================
--  Suppression des objets du périmètre pour une exécution rejouable en
--  environnement de démonstration uniquement.
-- =====================================================================

DROP POLICY IF EXISTS pol_users_admin            ON users;
DROP POLICY IF EXISTS pol_users_sel_employes     ON users;
DROP POLICY IF EXISTS pol_tx_admin               ON financial_transactions;
DROP POLICY IF EXISTS pol_tx_sel_dept            ON financial_transactions;
DROP POLICY IF EXISTS pol_tx_insert_own          ON financial_transactions;
DROP POLICY IF EXISTS pol_tx_update_brouillon    ON financial_transactions;
DROP POLICY IF EXISTS pol_doc_admin              ON sensitive_documents;
DROP POLICY IF EXISTS pol_doc_sel_classif        ON sensitive_documents;
DROP POLICY IF EXISTS pol_doc_insert_own         ON sensitive_documents;
DROP POLICY IF EXISTS pol_doc_update_own         ON sensitive_documents;
DROP POLICY IF EXISTS pol_doc_delete_own         ON sensitive_documents;
DROP POLICY IF EXISTS pol_evt_admin              ON security_events;
DROP POLICY IF EXISTS pol_evt_insert             ON security_events;
DROP POLICY IF EXISTS pol_evt_sel_observateur    ON security_events;

ALTER TABLE users                 NO FORCE ROW LEVEL SECURITY;
ALTER TABLE financial_transactions NO FORCE ROW LEVEL SECURITY;
ALTER TABLE sensitive_documents    NO FORCE ROW LEVEL SECURITY;
ALTER TABLE security_events        NO FORCE ROW LEVEL SECURITY;

DROP ROLE IF EXISTS app_observateur;
DROP ROLE IF EXISTS app_lecteur;
DROP ROLE IF EXISTS app_editeur;
DROP ROLE IF EXISTS app_admin;


-- =====================================================================
--  1. CRÉATION DES RÔLES ===============================================
-- =====================================================================

CREATE ROLE app_admin       LOGIN PASSWORD 'mdp_admin_demo';
CREATE ROLE app_editeur     LOGIN PASSWORD 'mdp_editeur_demo';
CREATE ROLE app_lecteur     LOGIN PASSWORD 'mdp_lecteur_demo';
CREATE ROLE app_observateur LOGIN PASSWORD 'mdp_observateur_demo';


-- =====================================================================
--  2. RÉVOCATIONS PAR DÉFAUT ===========================================
--  « Deny by default » : on retire tout droit public puis on ré-accorde
--  uniquement le nécessaire (moindre privilège).
-- =====================================================================

REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO app_admin, app_editeur, app_lecteur, app_observateur;


-- =====================================================================
--  3. FONCTIONS UTILITAIRES ============================================
--  Lisent les variables de session « app.* » posées par l'application.
--  current_setting(..., true) renvoie NULL si la variable est absente →
--  aucune fuite de données si l'application oublie de les poser.
-- =====================================================================

CREATE OR REPLACE FUNCTION public.current_utilisateur_id()
RETURNS INTEGER
LANGUAGE SQL STABLE
AS $$
    SELECT NULLIF(current_setting('app.utilisateur_id', TRUE), '')::INTEGER
$$;

CREATE OR REPLACE FUNCTION public.current_departement()
RETURNS TEXT
LANGUAGE SQL STABLE
AS $$
    SELECT NULLIF(current_setting('app.departement', TRUE), '')
$$;

GRANT EXECUTE ON FUNCTION public.current_utilisateur_id() TO app_admin, app_editeur, app_lecteur;
GRANT EXECUTE ON FUNCTION public.current_departement()       TO app_admin, app_editeur, app_lecteur;


-- =====================================================================
--  4. OCTROI DES PRIVILÈGES ============================================
--  app_admin      : tout (tables + séquences)
--  app_editeur    : écrit sur les tables métier, lecture sur users
--  app_lecteur    : lecture seule, colonnes RH masquées sur users
--  app_observateur: lecture seule du journal d'événements
-- =====================================================================

-- -------- users --------
GRANT SELECT, INSERT, UPDATE, DELETE ON users TO app_admin;
GRANT SELECT                      ON users TO app_editeur;
-- Lecteur : lecture seule et colonnes restreintes (pas de poste,
-- date_embauche ni niveau_sensibilite → données RH protégées)
GRANT SELECT (id, nom_complet, email, departement, actif, derniere_connexion)
      ON users TO app_lecteur;

-- -------- financial_transactions --------
GRANT ALL                          ON financial_transactions TO app_admin;
GRANT SELECT, INSERT, UPDATE       ON financial_transactions TO app_editeur;
GRANT SELECT                       ON financial_transactions TO app_lecteur;

-- -------- sensitive_documents --------
GRANT ALL                 ON sensitive_documents TO app_admin;
GRANT SELECT, INSERT,
      UPDATE, DELETE      ON sensitive_documents TO app_editeur;
GRANT SELECT             ON sensitive_documents TO app_lecteur;

-- -------- security_events (journal append-only) --------
GRANT ALL                ON security_events TO app_admin;
-- NB IMPORTANT — PostgreSQL exige le privilège SELECT pour insérer dans
-- une table soumise à RLS (les expressions WITH CHECK lisent la ligne).
-- Cela ne brise PAS le caractère append-only : sans politique SELECT
-- pour app_editeur, la RLS « default-deny » renvoie simplement 0 ligne
-- à toute tentative de relecture du journal.
-- Second point : un INSERT ... RETURNING imposerait de rendre la ligne
-- VISIBLE (la politique SELECT s'applique à la ligne renvoyée) → erreur.
-- C'est voulu : les INSERT du journal se font SANS RETURNING.
GRANT INSERT, SELECT     ON security_events TO app_editeur;
GRANT SELECT             ON security_events TO app_observateur;      -- peut lire (SIEM)

-- -------- séquences (nécessaires aux colonnes IDENTITY) --------
GRANT ALL     ON ALL SEQUENCES IN SCHEMA public TO app_admin;
GRANT USAGE,
      SELECT ON ALL SEQUENCES IN SCHEMA public TO app_editeur;


-- =====================================================================
--  5. ACTIVATION DE LA ROW LEVEL SECURITY ==============================
--  La clause FORCE étend la RLS au propriétaire des tables (l'admin base
--  postgres) : même celui-ci est soumis aux politiques → durcissement
--  supplémentaire pour une démonstration réaliste.
-- =====================================================================

ALTER TABLE users                  ENABLE  ROW LEVEL SECURITY;
ALTER TABLE users                  FORCE   ROW LEVEL SECURITY;
ALTER TABLE financial_transactions ENABLE  ROW LEVEL SECURITY;
ALTER TABLE financial_transactions FORCE   ROW LEVEL SECURITY;
ALTER TABLE sensitive_documents    ENABLE  ROW LEVEL SECURITY;
ALTER TABLE sensitive_documents    FORCE   ROW LEVEL SECURITY;
ALTER TABLE security_events        ENABLE  ROW LEVEL SECURITY;
ALTER TABLE security_events        FORCE   ROW LEVEL SECURITY;


-- =====================================================================
--  6. POLITIQUES RLS ===================================================
--  Une politique porte sur UNE table, UNE commande et UN rôle.
--  L'absence de politique = refus implicite (pattern « deny by default »).
-- =====================================================================

-- ---------------- users ----------------
CREATE POLICY pol_users_admin
    ON users FOR ALL
    TO app_admin
    USING (TRUE) WITH CHECK (TRUE);
--  notes : l'admin voit et gère tous les profils employés.

CREATE POLICY pol_users_sel_employes
    ON users FOR SELECT
    TO app_lecteur, app_editeur
    USING (current_utilisateur_id() = id
           OR current_departement() = departement);
--  notes : chacun se voit lui-même + ses collègues du même département.
--  Les rôles lecteur/éditeur n'ont AUCUNE politique UPDATE/DELETE sur
--  users → modification de profil impossible (réservé à l'admin/RH).

-- ---------------- financial_transactions ----------------
CREATE POLICY pol_tx_admin
    ON financial_transactions FOR ALL
    TO app_admin
    USING (TRUE) WITH CHECK (TRUE);

CREATE POLICY pol_tx_sel_dept
    ON financial_transactions FOR SELECT
    TO app_lecteur, app_editeur
    USING (current_utilisateur_id() = utilisateur_id
           OR current_departement() = departement);

CREATE POLICY pol_tx_insert_own
    ON financial_transactions FOR INSERT
    TO app_editeur
    WITH CHECK (current_utilisateur_id() = utilisateur_id
                AND current_departement() = departement);
--  notes : on n'insère que pour soi, dans son propre département.

CREATE POLICY pol_tx_update_brouillon
    ON financial_transactions FOR UPDATE
    TO app_editeur
    USING (current_utilisateur_id() = utilisateur_id
           AND statut = 'BROUILLON')
    WITH CHECK (current_utilisateur_id() = utilisateur_id);
--  notes : un éditeur ne modifie que ses transactions encore BROUILLON
--  (toute validée/émise devient immuable côté applicatif).

--  Pas de politique DELETE pour app_editeur → suppression impossible
--  (les écritures sur le journal d'audit la traceraient de toute façon).

-- ---------------- sensitive_documents ----------------
CREATE POLICY pol_doc_admin
    ON sensitive_documents FOR ALL
    TO app_admin
    USING (TRUE) WITH CHECK (TRUE);

CREATE POLICY pol_doc_sel_classif
    ON sensitive_documents FOR SELECT
    TO app_lecteur, app_editeur
    USING (current_utilisateur_id() = utilisateur_proprietaire
           OR classification = 'PUBLIC'
           OR (classification IN ('INTERNE', 'CONFIDENTIEL')
               AND current_departement() = departement));
--  notes : PUBLIC visible partout ; INTERNE/CONFIDENTIEL du même
--  département uniquement ; SECRET : propriétaire (voire admin) seulement.

CREATE POLICY pol_doc_insert_own
    ON sensitive_documents FOR INSERT
    TO app_editeur
    WITH CHECK (current_utilisateur_id() = utilisateur_proprietaire
                AND classification <> 'SECRET');
--  notes : on crée UNIQUEMENT pour soi, et jamais de classe SECRET (→ admin).

CREATE POLICY pol_doc_update_own
    ON sensitive_documents FOR UPDATE
    TO app_editeur
    USING (current_utilisateur_id() = utilisateur_proprietaire)
    WITH CHECK (current_utilisateur_id() = utilisateur_proprietaire);

CREATE POLICY pol_doc_delete_own
    ON sensitive_documents FOR DELETE
    TO app_editeur
    USING (current_utilisateur_id() = utilisateur_proprietaire);
--  notes : modification / suppression réservées au propriétaire.

-- ---------------- security_events (append-only) ----------------
CREATE POLICY pol_evt_admin
    ON security_events FOR ALL
    TO app_admin
    USING (TRUE) WITH CHECK (TRUE);

CREATE POLICY pol_evt_insert
    ON security_events FOR INSERT
    TO app_editeur
    WITH CHECK (TRUE);

CREATE POLICY pol_evt_sel_observateur
    ON security_events FOR SELECT
    TO app_observateur
    USING (TRUE);
--  notes : app_editeur peut écrire mais JAMAIS relire/modifier/supprimer ;
--  app_lecteur n'a ni lecture ni écriture sur le journal (moindre privilège).

COMMIT;


-- =====================================================================
--  7. EXEMPLES DE TEST (à reproduire dans psql) ========================
--  ---------------------------------------------------------------------
--  -- 1) Se connecter en tant que lecteur et poser le contexte :
--  \connect securisys_demo app_lecteur
--  SET app.utilisateur_id = '1';
--  SET app.departement    = 'FINANCES';
--
--  -- On ne voit que son département / soi-même :
--  SELECT id, nom_complet, departement FROM users;
--
--  -- L'accès aux données RH sensibles est refusé (permission column) :
--  SELECT poste, niveau_sensibilite FROM users;   -- ERREUR : permission denied
--
--  -- 2) En tant qu'éditeur, tenter de modifier une transaction validée :
--  \connect securisys_demo app_editeur
--  SET app.utilisateur_id = '1';
--  SET app.departement    = 'FINANCES';
--  UPDATE financial_transactions SET statut = 'COMPLETEE'
--   WHERE statut = 'COMPLETEE';                    -- 0 ligne mise à jour (RLS)
--
--  -- 3) Vérifier le caractère append-only du journal :
--  \connect securisys_demo app_editeur
--  SELECT * FROM security_events;                   -- 0 ligne (RLS « default-deny »)
--  INSERT INTO security_events (type_evenement, description, gravite)
--  VALUES ('CONNEXION', 'Connexion de démonstration', 2);     -- OK (INSERT only)
-- =====================================================================

-- Fin de access_control.sql