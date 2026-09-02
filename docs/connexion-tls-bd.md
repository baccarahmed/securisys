# Connexion chiffrée TLS à la base de données

Prototype de plateforme de sécurisation d'entreprise — **Phase 1, Étape 3**.

---

## 1. Pourquoi chiffrer la connexion à la base ?

1. **Confidentialité** : le mot de passe et les données échangés transitent
   chiffrés (un attaquant sur le réseau ne peut pas les lire).
2. **Intégrité** : toute altération en transit est détectée.
3. **Authentification du serveur** : le client vérifie que le serveur est
   bien *notre* PostgreSQL, pas un serveur pirate (anti-MITM).

> Sans TLS, l'authentification par mot de passe PostgreSQL circule en
> clair sur le réseau : la credendum méthodique est triviale.

---

## 2. Mise en place démontrée dans ce prototype

Le conteneur `securisys_demo-db` embarque une **mini-PKI de démonstration** :

```
docker/
├── gen_certs.sh          # génère la CA + le certificat serveur (openssl)
└── tls/
    ├── ca.crt            # autorité de certification (à distribuer aux clients)
    ├── ca.key            # clé privée de la CA (à protéger)
    ├── server.crt        # certificat du serveur (SAN: localhost, 127.0.0.1)
    └── server.key        # clé privée du serveur (600, jamais quitte le serveur)
```

La CA est **privée et locale** : les clients n'ont pas besoin d'une autorité
publique. En production, on utiliserait une PKI interne ou un certificat
public émis pour le FQDN du serveur.

### Régénérer les certificats

```bash
bash docker/gen_certs.sh          # (re)génère docker/tls/*
docker compose up -d --build db   # reconstruit le conteneur avec les certs
```

### Configuration serveur (ce que fait le conteneur)

Lancé avec les paramètres suivants (équivalent `postgresql.conf`) :

```ini
ssl = on
ssl_cert_file = '/etc/postgresql/tls/server.crt'
ssl_key_file  = '/etc/postgresql/tls/server.key'
ssl_ca_file   = '/etc/postgresql/tls/ca.crt'
ssl_min_protocol_version = 'TLSv1.2'
```

Pour **forcer** le TLS (refuser les connexions en clair), ajouter dans
`pg_hba.conf` :

```
# Connexions locales en TCP : TLS OBLIGATOIRE + mot de passe
hostssl all all all scram-sha-256
hostnossl all all all reject
```

---

## 3. Côté client — les modes SSL

libpq (`sslmode`) offre 6 modes. Pour ce prototype, seuls 3 sont utiles :

| Mode | Chiffre | Vérifie le serveur | Usage |
|---|---|---|---|
| `require` | oui | non | simple, mais vulnérable à un MITM |
| `verify-ca` | oui | validité de la chaîne | CA connue |
| **`verify-full`** | oui | chaîne **+ nom d'hôte** | **recommandé** |

### Avec `psql` (URI de connexion)

```bash
psql "postgresql://app_lecteur:mdp_lecteur_demo@localhost:55432/securisys_demo?\
  sslmode=verify-full&sslrootcert=docker/tls/ca.crt"
```

### Avec `psycopg2` (le script fourni)

```bash
python database/tls_test.py              # verify-full -> succès
python database/tls_test.py --no-verify  # require      -> chiffre sans vérifier
python database/tls_test.py --fake-ca    # CA invalide  -> refus (attendu)
```

Extrait de `database/tls_test.py` :

```python
connexion = psycopg2.connect(
    host="localhost", port=55432, dbname="securisys_demo",
    user="app_admin", password="...",
    sslmode="verify-full",
    sslrootcert="docker/tls/ca.crt",
)

# Vérification du canal réellement établi :
cur.execute("SELECT ssl, cipher, version FROM pg_stat_ssl WHERE pid = pg_backend_pid();")
```

---

## 4. Vérifier qu'une connexion est bien chiffrée

```sql
-- Depuis la session client :
SELECT ssl, cipher, version
FROM pg_stat_ssl
WHERE pid = pg_backend_pid();
```

Résultat attendu avec le prototype :
`ssl=t  |  TLS_AES_256_GCM_SHA384  |  TLSv1.3`

---

## 5. Pièges et bonnes pratiques

- **Ne jamais** utiliser `sslmode=disable` en production.
- `require` et `verify-ca` chiffrent mais ne prouvent **pas l'identité**
  du serveur : un attaquant en position intermédiaire peut se faire passer
  pour lui → privilégier **`verify-full`**.
- La clé privée du serveur doit rester non exportable ;
  `server.key` doit avoir `chmod 600` et appartenir à l'utilisateur `postgres`.
- Les certificats de démonstration (docker/tls) expirent dans **10 ans** :
  prévoir une politique de rotation en production.

---

*Exemple fondé sur un certificat de démonstration émis pour `localhost`.
En environnement réel, remplacer par un certificat pour le FQDN du serveur
(généré par une PKI d'entreprise ou un émetteur public).*