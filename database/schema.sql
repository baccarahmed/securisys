-- =====================================================================
--  schema.sql
--  Plateforme de sécurisation d'entreprise — Prototype
--  Phase 1, Étape 1 : Schéma PostgreSQL de la base
--  ---------------------------------------------------------------------
--  Ce script crée UNIQUEMENT la structure des données :
--    1. users                 (comptes employés / RH)
--    2. financial_transactions(mouvements financiers)
--    3. sensitive_documents   (documents sensibles classifiés)
--    4. security_events       (journal d'audit applicatif, append-only)
--
--  Il ne contient volontairement AUCUNE donnée et AUCUNE politique de
--  sécurité : les rôles, privilèges et politiques RLS sont définis dans
--  « database/access_control.sql » (à exécuter APRÈS ce fichier).
--
--  Pré-requis : PostgreSQL >= 12 (testé sur 14/15/16).
--  Lancement  : psql -U postgres -d securisys_demo -f database/schema.sql
--
--  Ordre d'exécution recommandé :
--    1. database/schema.sql
--    2. database/access_control.sql
-- =====================================================================


BEGIN;

-- =====================================================================
--  TABLE 1 : users
--  Comptes des employés de l'entreprise fictive.
--  Certaines colonnes sont des données RH sensibles (poste, date
--  d'embauche, niveau de sensibilisation) : leur visibilité sera
--  restreinte au niveau COLONNE (GRANT ciblé) + RLS au niveau LIGNE.
-- =====================================================================

CREATE TABLE users (
    id                 INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    nom_complet        TEXT        NOT NULL,
    email              TEXT        NOT NULL UNIQUE,
    poste              TEXT        NOT NULL,              -- données RH sensibles
    departement        TEXT        NOT NULL,              -- ex : FINANCES, RH, IT, VENTES
    date_embauche      DATE        NOT NULL,              -- données RH sensibles
    niveau_sensibilite SMALLINT    NOT NULL DEFAULT 1
                       CHECK (niveau_sensibilite BETWEEN 1 AND 3),  -- 1 = faible, 3 = élevé
    actif              BOOLEAN     NOT NULL DEFAULT TRUE,
    derniere_connexion TIMESTAMPTZ NULL
);

COMMENT ON COLUMN users.niveau_sensibilite IS
    'Niveau de sensibilisation cybersécurité (1 = faible, 3 = élevé). Donnée RH sensible.';
COMMENT ON COLUMN users.departement IS
    'Département de l''employé, utilisé comme axe de cloisonnement RLS.';


-- =====================================================================
--  TABLE 2 : financial_transactions
--  Virements et paiements réalisés par les utilisateurs.
--  ---------------------------------------------------------------------
--  La colonne « departement » est volontairement DÉNORMALISÉE : elle
--  simplifie l'écriture des politiques RLS (comparaison directe) et
--  évite un JOIN coûteux à chaque accès. En production, une contrainte
--  ou un trigger garantirait sa cohérence avec le département du user.
-- =====================================================================

CREATE TABLE financial_transactions (
    id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    reference          TEXT           NOT NULL UNIQUE,
    utilisateur_id     INTEGER        NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    departement        TEXT           NOT NULL,
    type_operation     TEXT           NOT NULL
                       CHECK (type_operation IN
                              ('VIRAT', 'VIR_SEPA', 'FACTURE_FOURNISSEUR',
                               'PAIEMENT', 'REMBOURSEMENT')),
    montant            NUMERIC(15,2)  NOT NULL CHECK (montant > 0),
    devise             CHAR(3)        NOT NULL DEFAULT 'EUR'
                       CHECK (devise = upper(devise)),
    iban_beneficiaire  TEXT           NOT NULL,
    statut             TEXT           NOT NULL DEFAULT 'BROUILLON'
                       CHECK (statut IN ('BROUILLON', 'COMPLETEE', 'REJETEE', 'SIGNALEE')),
    horodatage         TIMESTAMPTZ    NOT NULL DEFAULT now()
);

COMMENT ON TABLE financial_transactions IS
    'Transactions financières. La RLS restreint la lecture au département '
    'et la modification aux transactions BROUILLON de l''utilisateur.';
COMMENT ON COLUMN financial_transactions.iban_beneficiaire IS
    'IBAN du bénéficiaire (donnée fictive pour la démo — jamais de vraies données).';

-- =====================================================================
--  TABLE 3 : sensitive_documents
--  Documents à classifier. La RLS n'expose que :
--    - ses propres documents (propriétaire) ;
--    - les documents PUBLIC (tout le monde) ;
--    - les documents INTERNE du même département.
--  La création de documents SECRET est réservée à l''admin.
-- =====================================================================

CREATE TABLE sensitive_documents (
    id                        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    utilisateur_proprietaire  INTEGER     NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    departement               TEXT        NOT NULL,
    nom_fichier               TEXT        NOT NULL,
    classification            TEXT        NOT NULL DEFAULT 'INTERNE'
                              CHECK (classification IN ('PUBLIC', 'INTERNE',
                                                        'CONFIDENTIEL', 'SECRET')),
    taille_octets             BIGINT      NOT NULL DEFAULT 0 CHECK (taille_octets >= 0),
    hash_sha256               TEXT,       -- empreinte du fichier (intégrité, Phase 3)
    date_creation             TIMESTAMPTZ NOT NULL DEFAULT now(),
    derniere_modification     TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE sensitive_documents IS
    'Documents sensibles classifiés. Politiques RLS de lecture croisant '
    'propriété, classification et département.';

-- =====================================================================
--  TABLE 4 : security_events
--  Journal d'audit applicatif. Append-only : grâce à RLS, seul
--  l'insertion est autorisée pour le rôle applicatif ; la lecture est
--  réservée à l'admin et à l'observateur (SIEM / dashboard).
--  La colonne hash_sha256 sera alimentée par la chaîne de hachage
--  immuable implémentée en Phase 3.
-- =====================================================================

CREATE TABLE security_events (
    id             BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    horodatage     TIMESTAMPTZ NOT NULL DEFAULT now(),
    type_evenement TEXT        NOT NULL
                   CHECK (type_evenement IN
                          ('CONNEXION', 'ACCES_DOCUMENT', 'TRANSACTION',
                           'ALERTE_ANOMALIE', 'PHISHING_DETECTE', 'ALERTE_INTEGRITE')),
    utilisateur_id INTEGER     REFERENCES users(id) ON DELETE SET NULL,
    description    TEXT        NOT NULL,
    gravite        SMALLINT    NOT NULL DEFAULT 3 CHECK (gravite BETWEEN 1 AND 5),
    hash_sha256    TEXT        -- peuplé par l'outil d'audit (Phase 3)
);

COMMENT ON TABLE security_events IS
    'Journal d''événements de sécurité (append-only via RLS). Seront reliés '
    'à la chaîne de hachage immuable en Phase 3.';

-- =====================================================================
--  INDEX (performance pour les requêtes filtrées par RLS)
-- =====================================================================

CREATE INDEX idx_users_departement        ON users(departement);
CREATE INDEX idx_tx_utilisateur           ON financial_transactions(utilisateur_id);
CREATE INDEX idx_tx_departement           ON financial_transactions(departement);
CREATE INDEX idx_doc_proprietaire         ON sensitive_documents(utilisateur_proprietaire);
CREATE INDEX idx_doc_classification       ON sensitive_documents(classification);
CREATE INDEX idx_evt_horodatage           ON security_events(horodatage);
CREATE INDEX idx_evt_type_evenement       ON security_events(type_evenement);

COMMIT;

-- Fin de schema.sql