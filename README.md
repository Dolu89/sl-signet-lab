# sl-signet-lab

Labo **Stratum Local** complet en `docker compose` : un nœud Bitcoin Core sur un **signet privé « ouvert »**, `sl-server`, un explorateur de blocs léger, et des mineurs CPU simulés. Un **NerdMiner** (firmware forké) peut s'y connecter et **trouver de vrais blocs** sur ce réseau de test.

```
                    ┌────────────────────────── docker compose ───────────────────────────┐
 NerdMiner (Wi-Fi) ─┼──► :3332 sl-server ──IPC──► bitcoind (signet, challenge OP_TRUE)    │
                    │        ▲    ▲                    ▲            ▲                     │
 CPU (sl-swarm) ────┼────────┘    │                    │ RPC        │ RPC                 │
                    │   sl-observer :8080 (template live)   explorer :3002 (blocs, mineurs)│
 TLS (optionnel) ───┼──► :4332 HAProxy ──► sl-server:3332                                 │
                    └─────────────────────────────────────────────────────────────────────┘
```

| Service | Rôle | Accès |
| :--- | :--- | :--- |
| `bitcoind` | Bitcoin Core **32.1** (`bitcoin-node` multiprocess), signet privé `signetchallenge=51` | interne (RPC 38332) |
| `sl-server` | Serveur Stratum Local ([mutatrum/stratum-local](https://github.com/mutatrum/stratum-local) v0.2.0, commit `8883a42`) | `stratum-local://<ip>:3332` |
| `sl-observer` | Tableau de bord du template en cours (WebSocket) | http://localhost:8080 |
| `explorer` | Mini-explorateur (Python stdlib) : blocs, qui les a trouvés, paiements | http://localhost:3002 |
| `swarm` | `sl-swarm` : N mineurs CPU indépendants (chacun sa session et son adresse) | logs |
| `tls` *(profil)* | HAProxy, terminaison TLS devant `sl-server` | `stratum-local+tls://<ip>:4332` |

## Pourquoi un signet « ouvert » ?

Sur le **signet public**, chaque bloc doit être signé par ses opérateurs : un pool n'y trouvera jamais de bloc valide. Ici le nœud utilise son propre signet avec le challenge `51` (`OP_TRUE`) : **pas de signature requise**, n'importe quel mineur du labo peut trouver un bloc. La chaîne part de zéro, ne pèse rien, et n'a aucune valeur. Elle n'a d'ailleurs aucun pair : c'est votre réseau privé.

Le nœud tourne avec `maxtipage` très grand. Sinon une chaîne neuve ou restée longtemps à l'arrêt serait considérée « en synchronisation initiale », et Bitcoin Core refuserait de fournir des templates.

## Démarrage

Prérequis : Docker avec le plugin `compose` (Docker Desktop sur macOS/Windows, ou Docker Engine sur Linux). Les Dockerfiles prévoient amd64 et arm64 (Mac Apple Silicon, Raspberry Pi 64 bits), mais seul amd64 a été testé.

```bash
cp .env.example .env    # facultatif : pour changer les réglages
docker compose up -d --build
```

La première construction prend quelques minutes (compilation de `sl-server` et de `sl-swarm`). Pour mettre à jour un labo existant : `git pull` puis la même commande (la chaîne et le portefeuille sont conservés). Ensuite :

- explorateur : http://localhost:3002 (les blocs arrivent en quelques secondes) ;
- template en direct : http://localhost:8080 ;
- mineurs simulés : `docker compose logs -f swarm`.

Arrêter : `docker compose down`. Tout remettre à zéro (chaîne, portefeuille) : `docker compose down -v`.

## Brancher le NerdMiner

1. **Flasher le fork** NerdMiner avec Stratum Local : [Dolu89/NerdMiner_v2, branche `stratum-local`](https://github.com/Dolu89/NerdMiner_v2/tree/stratum-local), commit `18a38c7` ou plus récent. Le labo suit la spec Stratum Local **v0.2.0**, incompatible avec la v0.1.0 : un firmware plus ancien n'arrivera pas à s'enregistrer. Par exemple pour un T-Display S3 :
   ```bash
   pio run -e NerdminerV2 -t upload
   ```
   Autres cartes : `-e ESP32-2432S028R` (CYD), `-e ESP32-C3-super-mini`, etc. (voir `platformio.ini`).
2. **Créer une adresse** dans le portefeuille du labo. Le libellé apparaîtra dans l'explorateur à côté des blocs trouvés :
   ```bash
   docker compose exec bitcoind bitcoin-cli -datadir=/data -rpcwallet=lab getnewaddress nerdminer
   ```
3. **Configurer le NerdMiner** (portail Wi-Fi) :

   | Champ | Valeur |
   | :--- | :--- |
   | Pool URL | `stratum-local://192.168.1.50` (IP de la machine qui fait tourner Docker) |
   | Pool port | `3332` |
   | BTC address | l'adresse `tb1q…` de l'étape 2 (suffixe `.nom` facultatif pour le nom du worker) |

4. Le NerdMiner apparaît dans `docker compose logs -f sl-server` (`[CLIENT REGISTER] … agent=NerdMiner/…`). Ses blocs portent le tag `/NerdMiner/` dans l'explorateur.

Le port 3332 doit être joignable depuis le Wi-Fi : autorisez-le dans le pare-feu de la machine hôte si besoin.

## Mineurs simulés (`sl-swarm`)

Chaque mineur simulé ouvre sa propre connexion, s'enregistre sous son nom (`cpu-01`, `cpu-02`…), reçoit son propre `sessionExtranonce` et ajoute **sa propre sortie de paiement** à la coinbase qu'il hache. Les adresses sont créées une fois dans le portefeuille `lab`, puis réutilisées à chaque redémarrage : elles portent ces libellés dans l'explorateur.

Réglages via `.env` : `SWARM_MINERS` (4 par défaut) et `SWARM_HASHRATE` par mineur (`50k` ≈ un NerdMiner, `0` = autant que le CPU peut). Ou à la main :

```bash
docker compose run --rm swarm --url=stratum-local://sl-server:3332 --miners=8 --hashrate=0 \
  --rpc=http://lab:lab@bitcoind:38332/wallet/lab --name=fast
```

Les options principales sont `--require-payout` (refuser un job qui ne paie pas l'adresse du mineur), `--graffiti=TEXTE`, `--magic=0x…` et `-v` (log de chaque share) ; `sl-swarm --help` liste le reste.

Le protocole est implémenté une seule fois, dans `libslclient/` (C++11, sans allocation, MIT). Le simulateur et le firmware NerdMiner utilisent **exactement ce code**. Il est testé contre les vecteurs de test officiels de la spec, avec ASan/UBSan et un fuzzing du décodeur ; ces tests tournent aussi pendant la construction de l'image `swarm`.

## Difficulté : à quoi s'attendre

- **Au départ**, la difficulté du signet est au minimum (0,0011) : avec ~250 kH/s au total, un bloc sort toutes les ~20 s.
- **Ajustement tous les 2016 blocs**, ×4 au plus à chaque fois, vers une cible de 10 minutes par bloc. Avec un petit hashrate (mode « loterie », réglage par défaut), elle se stabilise sous 1 : le NerdMiner trouve alors des blocs à proportion de son hashrate (avec 20 % du hashrate, environ un bloc sur cinq).
- **Particularité de `sl-server`** (0.1.0 comme 0.2.0) : tant que la difficulté réseau est < 1, la cible de share n'est **jamais plus facile que celle du réseau**. Chaque share est donc aussi un bloc : au départ (difficulté 0,0011), un mineur à 50 kH/s attend en moyenne une centaine de secondes par share. La vardiff baisse bien sa difficulté interne (lignes `[VARDIFF]` de `docker compose logs sl-server`), mais les `SetTarget` envoyés restent plafonnés à la cible du réseau. Le plancher `SL_MIN_DIFF` ne joue sur la cible réelle qu'une fois la difficulté réseau au-dessus de 1.
- **Mode « réaliste »** (shares fréquentes, blocs rares, comme sur mainnet) : faites monter le hashrate réseau, par exemple `SWARM_HASHRATE=0` sur une machine à plusieurs cœurs. Une fois la difficulté au-dessus de 1, le NerdMiner envoie des shares toutes les ~10 s mais ne gagne plus que rarement.

## TLS devant `sl-server`

`sl-server` ne parle qu'en clair : la spec réserve `stratum-local://` (port 3332) au réseau local de confiance. Au-delà, il faut `stratum-local+tls://` (port 4332) ou un VPN, sans repli en clair. Le profil `tls` met **HAProxy** devant :

```bash
docker compose --profile tls up -d
```

- `tls-cert` génère un certificat auto-signé (`TLS_HOSTNAME`, plus `localhost`/`127.0.0.1`) dans le volume `tls-certs`.
- `tls/haproxy.cfg` termine le TLS sur `:4332` et relaie en clair vers `sl-server:3332`. Il ajoute surtout les **limites de connexions** que `sl-server` (0.2.0) n'a pas : `maxconn`, 20 connexions simultanées et 30 nouvelles connexions par 10 s par IP, `timeout client` de 5 min.

Test de bout en bout avec vérification du certificat :

```bash
docker run --rm -v sl-signet-lab_tls-certs:/certs alpine cat /certs/sl.crt > sl-lab.crt
```

```bash
sl-swarm --url=stratum-local+tls://localhost:4332 --tls-ca=sl-lab.crt --miners=2 --address=tb1q…
```

Sans `--tls-ca`, la poignée de main échoue (« certificate verify failed ») : il n'y a pas de repli en clair. `--tls-insecure` désactive la vérification, pour le labo uniquement.

**Sur un serveur public**, il faut :
- un vrai certificat (Let's Encrypt pour `pool.example.com`, avec `cat fullchain.pem privkey.pem` dans le `.pem` HAProxy) ;
- n'exposer **que** 4332, jamais 3332 ;
- relever `maxconn` et la limite de fichiers ouverts ensemble.

HAProxy ne protège pas de tout : une session déclarée avec un hashrate nul n'expire jamais côté `sl-server`, et la lecture du corps d'une trame n'a pas de délai d'expiration. Ces points sont à corriger en amont.

Côté mineurs, le fork Bitaxe de l'auteur gère `stratum-local+tls://`. Le fork NerdMiner de ce labo n'a **pas encore** le TLS.

## Commandes utiles

```bash
docker compose exec bitcoind bitcoin-cli -datadir=/data getblockchaininfo
```

```bash
docker compose exec bitcoind bitcoin-cli -datadir=/data -rpcwallet=lab getbalances
```

```bash
docker compose logs -f sl-server
```

La récompense d'un bloc devient dépensable après 100 confirmations (elle apparaît d'abord en `immature`).

## Structure

```
docker-compose.yml   .env.example
bitcoin/             image Bitcoin Core 32.1 (binaire officiel vérifié par SHA256) + entrypoint
stratum-local/       image sl-server / sl-observer / sl-miner-sim (build depuis le commit épinglé)
explorer/            mini-explorateur (un fichier Python, aucune dépendance)
libslclient/         bibliothèque client Stratum Local portable + tests (vecteurs de la spec)
sl-swarm/            simulateur multi-mineurs CPU (C++17, TLS optionnel via OpenSSL)
tls/haproxy.cfg      frontal TLS
```

Compiler et tester `sl-swarm` hors Docker (Linux ou macOS, CMake et OpenSSL requis) :

```bash
cmake -S sl-swarm -B build && cmake --build build -j && ./build/test_slc
```

## Sécurité

- Les identifiants RPC (`lab`/`lab`) ne servent qu'à l'intérieur du réseau compose : le port RPC n'est pas publié.
- Ce signet est volontairement ouvert : tout appareil qui joint le port 3332 peut miner dessus. C'est sans enjeu (les coins n'ont aucune valeur), mais n'exposez pas ce port sur Internet.
- `sl-server` 0.2.0 est un logiciel jeune (BIP en brouillon, changements incompatibles possibles avant la 1.0) : c'est un labo, pas une base de production.
