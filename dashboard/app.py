#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
app.py — Tableau de bord de la plateforme de sécurisation (Streamlit)
=====================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 3, Étape 8.

Consolide, sur une seule page, l'ensemble des signaux produits par les
phases 1 et 2 :
  · l'activité base de données (chronique simulée, distribution horaire,
    volumes) ;
  · les alertes du moteur de détection (Isolation Forest + playbook
    SIEM) du lot frais, JUSTIFIÉES en français ;
  · la matrice de risque dérivée des types d'alerte déclenchés ;
  · les verdicts du filtre anti-phishing sur les courriels simulés.

L'application ne fait AUCUN calcul de fond : elle se nourrit des fichiers
CSV générés par les modules amont (data/*.csv), ce qui garantit une
relecture exacte de la chaîne. Elle s'exécute avec :
    streamlit run dashboard/app.py

Les blocs « Base de données en direct » communiquent avec PostgreSQL via
les mêmes conventions (SECURISYS_DB_*) et sont optionnels : si la base
est injoignable, la section affiche un message clair au lieu d'échouer.
"""

from __future__ import annotations

import os
import sys

try:
    import pandas as pd
    import streamlit as st
except ImportError:
    print("Installez les dépendances : pip install -r requirements.txt")
    raise

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CA_TLS = os.path.join(RACINE, "docker", "tls", "ca.crt")
DOSSIERS_DONNEES = [
    os.path.join(RACINE, "ai_modules", "anomaly_detection", "data"),
    os.path.join(RACINE, "email_security", "data"),
]

CORRESPONDANCE_MOTIF = {           # intention -> (gravité 1-5, vraisemblance)
    "volume_extreme":        (3, "moyenne"),
    "tentatives_multiples":  (4, "faible"),     # force brute rare mais lourde
    "ip_externe":            (5, "moyenne"),    # bras d'exfiltrateur
    "catalogue_sensible":    (5, "faible"),     # drame seulement si exploité
    "action_inattendue":     (4, "moyenne"),
}

RECOMMANDATIONS = {
    "volume_extreme": "Renforcer les contrôles de volume sur les exports ; "
                      "alerter si volume > 5 MAD de la médiane de l'action.",
    "tentatives_multiples": "Verrouillage de session après 5 échecs, "
                            "verrouillage temporaire IP, suivi SOC.",
    "ip_externe": "Restreindre l'accès réseau aux plages internes ; "
                  "connexions VPN nues non autorisées.",
    "catalogue_sensible": "Politique RLS stricte (Phase 1) : lecture d'un "
                          "catalogue SECRET = refus au niveau base.",
    "action_inattendue": "Réviser les rôles applicatifs : toute nouvelle "
                         "action doit être déclarée et approuvée.",
}


@st.cache_data(show_spinner=False)
def charger(nom_fichier: str) -> pd.DataFrame | None:
    """Retrouve un CSV généré en amont, quel que soit son dossier."""
    for dossier in DOSSIERS_DONNEES:
        chemin = os.path.join(dossier, nom_fichier)
        if os.path.exists(chemin):
            return pd.read_csv(chemin, encoding="utf-8")
    return None


def base_donnees_vivante() -> tuple[pd.DataFrame | None, str]:
    """
    (Facultatif) Interroge PostgreSQL sur les security_events réels de la
    démo via psycopg2 (conventions SECURISYS_DB_*). Retourne (data, échec)
    sans jamais faire échouer la page.
    """
    try:
        import psycopg2
    except ImportError:
        return None, "psycopg2 absent : installation requise pour le bloc « base en direct »."
    cfg = {
        "host": os.environ.get("SECURISYS_DB_HOST", "localhost"),
        "port": int(os.environ.get("SECURISYS_DB_PORT", "55432")),
        "dbname": os.environ.get("SECURISYS_DB_NAME", "securisys_demo"),
        "user": os.environ.get("SECURISYS_DB_USER", "app_observateur"),
        "password": os.environ.get("SECURISYS_DB_PASSWORD", "mdp_observateur_demo"),
    }
    try:
        connexion = psycopg2.connect(**cfg, sslmode=os.environ.get("SECURISYS_DB_SSLMODE", "verify-full"), sslrootcert=os.environ.get("SECURISYS_DB_SSLROOTCERT", CA_TLS))
        with connexion.cursor() as cur:
            cur.execute("SELECT type_evenement, COUNT(*) FROM security_events "
                        "GROUP BY type_evenement ORDER BY COUNT(*) DESC;")
            resultat = cur.fetchall()
            cur.execute("SELECT horodatage, type_evenement, gravite, "
                        "description FROM security_events "
                        "WHERE type_evenement = 'ALERTE_ANOMALIE' "
                        "ORDER BY horodatage DESC LIMIT 50;")
            recentes = cur.fetchall()
        connexion.close()
        tableau = pd.DataFrame(resultat,
                               columns=["type_evenement", "nombre"])
        tableau_recent = pd.DataFrame(recentes,
                                      columns=["horodatage", "type_evenement",
                                               "gravite", "description"])
        tableau_recent["horodatage"] = pd.to_datetime(tableau_recent["horodatage"])
        return (tableau, tableau_recent, None)
    except psycopg2.Error as erreur:
        return None, None, f"Base injoignable ({erreur}). Connexion facultative."


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    st.set_page_config(page_title="Securisys-Demo — Tableau de bord",
                       layout="wide")
    st.title("🛡️ Securisys-Demo — Tableau de bord de sécurisation")
    st.caption("Prototype libre et indépendant. Données simulées — "
               "les verdicts proviennent des CSV des phases 1-2.")

    # ------------------------------------------------------------------
    # 1. Chargement des sources (tolérante si les fichiers manquent)
    # ------------------------------------------------------------------
    lot = charger("anomalies_detectees.csv")
    scores = charger("logs_scores.csv")
    brute = charger("lot_nouveau.csv")
    verdicts = charger("verdicts.csv")
    corpus = charger("emails_2026.csv")

    # ------------------------------------------------------------------
    # 2. Chiffres clés supra (3 rangées de métriques)
    # ------------------------------------------------------------------
    col_kpi = st.columns(6)
    if lot is not None:
        nb_alertes = int((lot["alerte_ensemble"] == 1).sum())
        nb_lot = len(lot)
        nb_reelles = int(lot["est_anomalie"].sum()) if "est_anomalie" in lot else 0
        col_kpi[0].metric("Alertes (lot frais)", f"{nb_alertes}"
                          + (f" / {nb_reelles} réelles" if nb_reelles else ""))
        isol = int(lot["detection_isolation_forest"].sum())
        col_kpi[1].metric("dont Isolation Forest", isol)
        col_kpi[2].metric("dont Playbook SIEM",
                          int((lot[["motif_volume_extreme", "motif_tentatives_multiples",
                                    "motif_ip_externe", "motif_catalogue_sensible",
                                    "motif_action_inattendue"]].any(axis=1)).sum()))
    else:
        col_kpi[0].metric("Alertes (lot frais)", "—")
    if verdicts is not None:
        nb_hame = int((verdicts["verdict"] == "HAMEÇONNAGE").sum())
        col_kpi[3].metric("Hameçonnages bloqués", nb_hame)
        if "label_phishing" in verdicts:
            reels = int((verdicts["label_phishing"] == 1).sum())
            col_kpi[4].metric("Attaques réelles", reels)
            col_kpi[5].metric("Rappel", f"{nb_hame / max(1, reels):.0%}")
    else:
        col_kpi[3].metric("Hameçonnages bloqués", "—")

    st.divider()

    # ------------------------------------------------------------------
    # 3. Activité base de données (chronique d'entraînement)
    # ------------------------------------------------------------------
    st.subheader("Activité base de données (chronique simulée)")
    if scores is not None:
        gauche, droite = st.columns(2)
        with gauche:
            st.markdown("**Répartition des actions**")
            compteur_action = (scores["action"].value_counts()
                               .rename_axis("action").reset_index(name="nombre"))
            st.bar_chart(compteur_action.set_index("action"))
        with droite:
            st.markdown("**Activité par heure (journée type)**")
            par_heure = (scores["heure"].value_counts()
                         .reindex(range(24), fill_value=0))
            st.bar_chart(par_heure.rename("événements"))
        st.caption("Base : données/logs_scores.csv — 4 645 événements générés.")
    else:
        st.info("Chronique absente : lancez simulate_db_logs.py puis "
                "train_isolation_forest.py.")

    # ------------------------------------------------------------------
    # 4. Flux d'alertes du moteur de détection
    # ------------------------------------------------------------------
    st.subheader("Flux d'alertes — moteur de détection (lot frais de 21 jours)")
    if lot is not None:
        a_alerte = lot[lot["alerte_ensemble"] == 1].copy()
        affichage = a_alerte[[c for c in
                              ["horodatage", "utilisateur", "action",
                               "table_cible", "volume_lignes", "adresse_ip",
                               "justification", "score_isolation_forest"]
                              if c in a_alerte.columns]]
        if not affichage.empty:
            st.dataframe(affichage.sort_values("score_isolation_forest",
                                               ascending=False),
                         use_container_width=True, hide_index=True)
        with st.expander("Mots-clés du fil d'alerte ISOLATION FOREST seul"):
            st.write("11 événements sur 26 portés par le forest ; les 15 autres "
                     "(volume dans les clous, catalogue classifié, force brute) "
                     "sont reconnus par le playbook SIEM — lire la synthèse "
                     "docs/synthese_fin_projet.md.")
    else:
        st.info("Aucune alerte : exécutez d'abord detect_anomalies.py "
                "--sortie …/data/anomalies_detectees.csv")

    # ------------------------------------------------------------------
    # 5. Matrice de risque (motif → gravité × vraisemblance)
    # ------------------------------------------------------------------
    st.subheader("Matrice de risque (agrégée sur le lot frais)")
    if lot is not None:
        motifs_colonnes = [m for m in CORRESPONDANCE_MOTIF if f"motif_{m}" in lot]
        comptes = {m: int(lot[f"motif_{m}"].sum()) for m in motifs_colonnes}
        lignes = []
        for motif, (gravite, plausibilite) in CORRESPONDANCE_MOTIF.items():
            lignes.append({
                "Motif déclenché": motif,
                "Détections": comptes.get(motif, 0),
                "Gravité (1-5)": gravite,
                "Vraisemblance": plausibilite,
                "Recommandation": RECOMMANDATIONS[motif],
            })
        st.dataframe(pd.DataFrame(lignes), use_container_width=True,
                     hide_index=True)
    else:
        st.info("Matrice indisponible faute de flux d'alertes.")

    # ------------------------------------------------------------------
    # 6. Anti-phishing — verdicts des courriels
    # ------------------------------------------------------------------
    st.subheader("Filtre anti-phishing (courriels simulés)")
    if verdicts is not None:
        repartition = verdicts["verdict"].value_counts().rename_axis("verdict") \
            .reset_index(name="messages")
        st.bar_chart(repartition.set_index("verdict"))
        with st.expander("Échantillon des messages classés"):
            echantillon = verdicts[[c for c in
                                    ["expediteur", "sujet", "probabilite", "verdict"]
                                    if c in verdicts.columns]]
            echantillon["sujet"] = echantillon["sujet"].astype(str).str[:60]
            st.dataframe(echantillon.head(25), use_container_width=True,
                         hide_index=True)
    else:
        st.info("Verdicts absents : lancez predict.py --csv …/emails_2026.csv")

    # ------------------------------------------------------------------
    # 7. Base de données en direct (optionnel) — journal SIEM
    # ------------------------------------------------------------------
    st.subheader("Base de données PostgreSQL — contrôle de santé")
    avec_exp = st.expander("Aperçu des security_events (facultatif, "
                           "rôle app_observateur)")
    with avec_exp:
        donnees_bd, recentes, echec = base_donnees_vivante()
        if donnees_bd is not None:
            gauche, droite = st.columns(2)
            with gauche:
                st.markdown("**Répartition par type d'événement**")
                st.dataframe(donnees_bd, use_container_width=True,
                             hide_index=True)
            with droite:
                st.markdown("**Journal ALERTE_ANOMALIE (50 dernières) "
                            "— frise par jour**")
                if len(recentes):
                    par_jour = recentes.set_index("horodatage") \
                        .resample("D").size().rename("alertes")
                    st.bar_chart(par_jour)
                    st.dataframe(recentes[["horodatage", "gravite",
                                           "description"]].head(15),
                                 use_container_width=True, hide_index=True)
                else:
                    st.info("Aucune alerte journalisée.")
            st.caption("Lecture confiée au rôle app_observateur (Phase 1 : "
                       "RLS + journal append-only).")
        else:
            st.warning(echec)

    st.divider()
    st.caption("Securisys-Demo — prototype pédagogique. Toutes les données "
               "sont simulées ; aucune production n'est touchée.")


if __name__ == "__main__":
    main()