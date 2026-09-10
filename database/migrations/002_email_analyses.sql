-- =====================================================================
--  Migration 002 : Table emails_analyses
--  Plateforme de sécurisation d'entreprise — Prototype
--  Phase 2 bis : stockage des résultats d'analyse Gmail
--  ---------------------------------------------------------------------
--  Cette table stocke les métadonnées issues de l'analyse Gmail
--  (phishing + domaine). Elle est distincte du journal append-only
--  security_events (Phase 1) et ne porte pas de politique RLS
--  « append-only », mais bénéficie du modèle RLS existant.
-- =====================================================================

-- Suppression propre en cas de rejeu (optionnel, selon stratégie)
DROP TABLE IF EXISTS emails_analyses CASCADE;

CREATE TABLE emails_analyses (
    id                  BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    message_id_gmail    TEXT        NOT NULL UNIQUE,
    -- Message identifiant Gmail unique (fourni par l'OAuth2 token)
    date_reception      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Date de réception telle que fournie par Gmail API
    expediteur          TEXT        NOT NULL,
    -- Adresse email de l'expéditeur
    verdict_texte       TEXT        NOT NULL DEFAULT 'SAIN',
    -- Verdict texte : HAMEÇONNAGE / SUSPECT / SAIN
    verdict_liens       JSONB,
    -- Tableau d'objets {domaine, raisons} pour chaque URL suspecte
    verdict_pieces_jointes JSONB,
    -- Tableau d'objets {type, décision} pour chaque pièce jointe
    verdict_final       TEXT        NOT NULL DEFAULT 'SAIN',
    -- Verdict final combiné (peut être qualifié par le signal domaine)
    score_phishing      REAL,       -- Probabilité du modèle TF-IDF/logit (0..1)
    date_analyse        TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Date/heure du traitement
    CONSTRAINT chk_verdict_texte CHECK (verdict_texte IN ('HAMEÇONNAGE', 'SUSPECT', 'SAIN')),
    CONSTRAINT chk_verdict_final CHECK (verdict_final IN ('HAMEÇONNAGE', 'SUSPECT', 'SAIN')),
    CONSTRAINT chk_score_range CHECK (score_phishing >= 0 AND score_phishing <= 1)
);

-- Index unique pour éviter doublons en cas de rejeu
CREATE UNIQUE INDEX idx_ema_message_id_gmail ON emails_analyses(message_id_gmail);

-- Index de performance sur le verdict pour les requêtes SIEM
CREATE INDEX idx_ema_verdict_final ON emails_analyses(verdict_final);
CREATE INDEX idx_ema_date_analyse ON emails_analyses(date_analyse);

-- Commentaires docent l'origine des données
COMMENT ON TABLE emails_analyses IS
    'Métadonnées d'analyse de courriels Gmail (phishing + domaine). '
    'Correspondance 1:1 avec un message Gmail ; les doublons sont interdits '
    'via l'index unique sur message_id_gmail. Aucune politique RLS deny-by-default '
    'n\'est appliquée : les rôles app_editeur et app_observateur peuvent lire '
    'ces résultats dans le cadre du tableau de bord SIEM.';