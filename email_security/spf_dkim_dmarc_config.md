# Authentification des e-mails : SPF, DKIM, DMARC

Prototype de plateforme de sécurisation d'entreprise — **Phase 1, Étape 2**.
Domaine fictif utilisé pour la démonstration : **`entreprise-demo.fr`**.
Les adresses IP ci-dessous appartiennent aux plages **réservées à la documentation**
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` — RFC 5737). N'utilisez
jamais d'adresses réellement routables dans un exemple.

---

## 1. Pourquoi ces trois mécanismes ?

Un attaquant peut envoyer un e-mail **en falsifiant l'expéditeur** (`Spoofing`).
Trois mécanismes DNS s'additionnent pour rendre cette falsification détectable
(tous les trois sont déclarés en **TXT** dans le DNS) :

| Mécanisme | Rôle | Vérifie |
|---|---|---|
| **SPF** | Qui a le droit d'envoyer au nom du domaine ? | l'adresse IP du serveur d'envoi |
| **DKIM** | Le message a-t-il été signé par le domaine ? | la signature cryptographique dans l'en-tête `DKIM-Signature` |
| **DMARC** | Que faire si SPF et/ou DKIM échouent ? | l'alignement `From` / `MAIL FROM` (SPF) et `From` / `d=` (DKIM) |

> **DMARC seul n'a de sens qu'avec SPF et DKIM en place.** Sans SPF/DKIM,
> DMARC ne peut pas discriminer le légitime du frauduleux.

### Environnement cible de la démo
- **Serveur d'envoi (relais SMTP)** : `mail.entreprise-demo.fr` (Postfix)
- **Serveur de réception (IMAP)** : `imap.entreprise-demo.fr` (Dovecot)
- **Sous-domaine de signature** : `selector1._domainkey.entreprise-demo.fr`

---

## 2. Les enregistrements DNS à créer — tableau récapitulatif

| Type | Nom (FQDN) | Valeur | TTL |
|---|---|---|---|
| A | `mail.entreprise-demo.fr` | `203.0.113.10` | 3600 |
| A | `imap.entreprise-demo.fr` | `203.0.113.11` | 3600 |
| MX | `entreprise-demo.fr` | `10 mail.entreprise-demo.fr.` | 3600 |
| TXT | `entreprise-demo.fr` | `v=spf1 mx ip4:203.0.113.0/24 -all` | 3600 |
| TXT | `selector1._domainkey.entreprise-demo.fr` | `v=DKIM1; k=rsa; p=<clé_publique_encodée>` | 3600 |
| TXT | `_dmarc.entreprise-demo.fr` | `v=DMARC1; p=quarantine; …` | 3600 |

---

## 3. SPF — Sender Policy Framework

### Enregistrement recommandé

```
entreprise-demo.fr.  IN  TXT  "v=spf1 mx ip4:203.0.113.0/24 -all"
```

| Mécanisme | Explication |
|---|---|
| `mx` | le serveur MX (envoi depuis `mail`) est autorisé |
| `ip4:203.0.113.0/24` | le bloc IP du site de l'entreprise est autorisé |
| `-all` | **toute autre source = échec SPF** (le plus strict) |

### Règles et pièges
- **Limite des 10 consultations DNS** : SPF est résolu pendant le transit du
  message ; chaque `include:` compte. Un `-all` rapide évite d'épuiser le budget.
- « Softfail » `~all` : le message passe mais est marqué suspect — à utiliser
  seulement en phase de test. « Fail » `-all` bloque réellement.
- Un `+all` est **proscrit** (autorise réellement tout le monde).
- Ne jamais mélanger 2 enregistrements SPF sur le même nom (le DNS les
  concaténerait → erreur de syntaxe). **Un seul TXT SPF par domaine.**

### Commandes de vérification

```bash
# Résoudre l'enregistrement SPF
dig +short TXT entreprise-demo.fr

# Sur PowerShell (équivalent Windows)
Resolve-DnsName -Name entreprise-demo.fr -Type TXT
```

---

## 4. DKIM — DomainKeys Identified Mail

### 4.1 Générer les clés (OpenDKIM)

```bash
# Créer la paire de clés pour le sélecteur « selector1 » (RSA 2048 bits)
opendkim-genkey -s selector1 -d entreprise-demo.fr -b 2048 -D /etc/opendkim/keys/entreprise-demo.fr/

# Le fichier « selector1.txt » contient l'enregistrement TXT à publier :
cat /etc/opendkim/keys/entreprise-demo.fr/selector1.txt
#   selector1._domainkey	IN	TXT	( "v=DKIM1; k=rsa; "
#     "p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA..." )  ; ----- DKIM key selector1
```

### 4.2 Enregistrement DNS

```
selector1._domainkey.entreprise-demo.fr.  IN  TXT  "v=DKIM1; k=rsa; p=<clé_publique>"
```

> On publie **uniquement la clé publique `p=…`** — la clé privée reste sur le
> serveur (`/etc/opendkim/keys/…/selector1.private`) en lecture stricte
> (`chown opendkim:opendkim`, `chmod 600`). Sa compromission = capacité de
> forge de signatures légitimes → **rotation du sélecteur = révocation**.

### 4.3 Configuration Postfix + OpenDKIM

`/etc/opendkim.conf` (extrait)
```
Mode                sv
KeyTable            /etc/opendkim/KeyTable
SigningTable        /etc/opendkim/SigningTable
InternalHosts       /etc/opendkim/TrustedHosts
Socket              inet:8891@localhost
Selector            selector1
Canonicalization    relaxed/relaxed
```

`/etc/opendkim/KeyTable`
```
selector1._domainkey.entreprise-demo.fr entreprise-demo.fr:selector1:/etc/opendkim/keys/entreprise-demo.fr/selector1.private
```

`/etc/postfix/main.cf` (extraits)
```
# Faire transiter les e-mails par le filtre OpenDKIM (milter)
smtpd_milters           = inet:localhost:8891
non_smtpd_milters       = $smtpd_milters
milter_default_action   = accept
```

> **Canonicalization `relaxed/relaxed`** : tolérante aux légères reformatages
> des MTA intermédiaires (recommandé). `simple/simple` est le plus strict mais
> fragile.

---

## 5. DMARC — Domain-based Message Authentication, Reporting & Conformance

### Déploiement progressif recommandé

```
# Étape 1 — Surveillance (aucun impact) :   p=none
# Étape 2 — Quarantaine des suspects :      p=quarantine
# Étape 3 — Rejet des non-authentifiés :    p=reject
```

### Enregistrement final recommandé

```
_dmarc.entreprise-demo.fr.  IN  TXT  "v=DMARC1; p=quarantine; pct=100; sp=quarantine;
    adkim=s; aspf=s; fo=1; rua=mailto:dmarc@entreprise-demo.fr; ruf=mailto:dmarc-forensic@entreprise-demo.fr"
```

| Étiquette | Sens | Valeur de l'exemple |
|---|---|---|
| `v` | version du protocole | `DMARC1` |
| `p` | politique pour le domaine racine | `quarantine` |
| `sp` | politique pour les sous-domaines | `quarantine` |
| `pct` | % de messages auxquels appliquer la politique | `100` |
| `adkim` / `aspf` | alignement **strict (`s`)** ou relâché (`r`) | `s` / `s` |
| `fo` | types de données forensiques demandées (1 = tout échec) | `1` |
| `rua` | rapports agrégés quotidiens (XML) | `mailto:…` |
| `ruf` | rapports forensiques (par message) | `mailto:…` |

### Alignement des identités — pourquoi c'est important

DMARC compare l'identité que **l'utilisateur voit** (`From:`) avec celles que
**les protocoles vérifient** (`MAIL FROM` pour SPF, `d=` de DKIM) :

```
From: CEO@entreprise-demo.fr            ← montré à l'utilisateur (RFC 5322)
MAIL FROM: mkt-newsletter@entreprise-demo.fr   ← contrôlé par SPF
DKIM d=entreprise-demo.fr                          ← contrôlé par DKIM
```

L'alignement **relâché (`r`)** tolère un sous-domaine différent (`news.entreprise-demo.fr`),
l'alignement **strict (`s`)** exige le même domaine exact. Pour des messages
d'onglet marketing, soumettez également le sous-domaine aux mêmes verrous.

### Rapports DMARC
- `rua` génère un rapport XML journalier par expéditeur légitime
  (`<table><record><row>…`). Consommez-les avec une passerelle dédiée
  (ex : `rua=mailto:dmarc@…`).
- Sans `rua`, vous n'avez **aucune visibilité** sur qui envoie en votre nom.

---

## 6. Ordre d'activation recommandé (check-list)

1. [ ] Publier SPF (`-all`) et vérifier avec `dig`.
2. [ ] Générer la paire DKIM, publier `selector1._domainkey`, activer le milter.
3. [ ] Publier DMARC **`p=none`** et collecter `rua` pendant ~2 semaines.
4. [ ] Analyser les rapports : sources « non alignées » = 0.
5. [ ] Passer à **`p=quarantine`**, puis à **`p=reject`** quand les faux
      positifs sont maîtrisés.
6. [ ] Surveiller `pct`, `adkim`, `aspf` et les rapports `ruf`.

---

## 7. Outils de validation gratuits

| Outil | Usage |
|---|---|
| `dig` / `Resolve-DnsName` | lire les enregistrements DNS |
| [Kitterman SPF Wizard](https://www.kitterman.com/spf/validate.html) | valider la syntaxe SPF |
| [dmarcian](https://dmarcian.com/) | vérifier DMARC et lire les rapports |
| Mail-Tester / mail-tester.com | score SPF+DKIM+DMARC d'un e-mail réel |

---

*Toutes les valeurs de cet exemple sont fictives et issues des espaces réservés
RFC 5737. En production, remplacez l'IP, le domaine et les clés, et attention :
la publication DMARC relève d'un changement **d'impact fort** — à planifier.*