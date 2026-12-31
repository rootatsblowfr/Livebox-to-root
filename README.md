# Livebox-to-root

Outil et documentation pour obtenir un accès root SSH sur une Livebox Pro
Sagemcom en utilisant la faille de restauration de sauvegarde de configuration.

> **Testé uniquement sur Livebox Pro V3 et Livebox Pro V4.**
> Aucun test n'a été effectué sur les autres Livebox, les Livebox grand public
> classiques ou les firmwares plus récents. Le comportement peut différer.
> Utilisez ce dépôt uniquement sur un appareil qui vous appartient.

## Sommaire

- [Ce que fait ce dépôt](#ce-que-fait-ce-dépôt)
- [Prérequis](#prérequis)
- [Démarrage rapide](#démarrage-rapide)
- [Procédure détaillée](#procédure-détaillée)
- [Comment ça marche](#comment-ça-marche)
- [Après le root](#après-le-root)
- [Dépannage](#dépannage)
- [Fichiers du dépôt](#fichiers-du-dépôt)
- [Travail de recherche](#travail-de-recherche)
- [Nettoyage et retour en arrière](#nettoyage-et-retour-en-arrière)
- [Licence](#licence)

## Ce que fait ce dépôt

- Explique la procédure complète pour obtenir un shell root SSH sur une
  Livebox Pro V3 ou V4.
- Fournit un script prêt à l'emploi, `scripts/livebox_root.py`, qui :
  1. s'authentifie sur l'API web de la box ;
  2. télécharge et déchiffre la sauvegarde de configuration courante ;
  3. fabrique une sauvegarde de configuration spéciale qui déploie une clé SSH
     publique, un `sshd_config` et un watchdog ;
  4. l'envoie à la box via `restoreFrom` ;
  5. peut redémarrer la box et attendre l'ouverture du port SSH 2222.
- Documente le travail de rétro-ingénierie qui a mené à la découverte de la
  faille et les précautions à prendre.

Ce dépôt **ne modifie pas le bootloader, l'IPL, U-Boot, l'UBI de boot, la
partition `permanent_param` ou les volumes de firmware signés**. L'écriture se
limite à l'overlay du système de fichiers (`filesystem2`).

**Testé uniquement sur :**
- Livebox Pro V3, firmware SG91170048, noyau Linux 2.6.28.8 ;
- Livebox Pro V4, firmware SG91160118, noyau Linux 2.6.28.8.

## Prérequis

- Un PC sur le même réseau local que la Livebox.
- L'adresse IP LAN de la box (par exemple `192.168.1.17` ou `192.168.1.2`).
- Le mot de passe de l'interface web admin (`admin`).
- Python 3.8 ou plus récent.
- Le module Python `pycryptodome`.
- Une clé SSH publique, de préférence RSA (les vieux `sshd` Sagemcom gèrent
  mieux les clés RSA que les clés Ed25519).

Installation de `pycryptodome` :

```bash
pip install pycryptodome
```

Création d'une paire de clés si vous n'en avez pas :

```bash
ssh-keygen -t rsa -b 2048 -f lb_root_key
```

La clé publique à autoriser est alors `lb_root_key.pub`.

## Démarrage rapide

Remplacez `BOX_IP` par l'IP de votre box et `ADMIN_PASSWORD` par le mot de
passe de l'interface web.

### 1. Essai à blanc

Le script se connecte, télécharge la sauvegarde actuelle, la déchiffre et
fabrique la sauvegarde root, mais n'écrit rien sur la box.

```bash
python scripts/livebox_root.py BOX_IP \
  --password 'ADMIN_PASSWORD' \
  --pubkey /chemin/vers/lb_root_key.pub \
  --outdir livebox-root-output
```

### 2. Application

```bash
python scripts/livebox_root.py BOX_IP \
  --password 'ADMIN_PASSWORD' \
  --pubkey /chemin/vers/lb_root_key.pub \
  --outdir livebox-root-output \
  --apply --reboot
```

La réponse attendue de `restoreFrom` est `XMO_INTERNAL_ERR`. C'est normal :
la restauration est volontairement interrompue après l'écriture des fichiers,
pour éviter que l'overlay `filesystem2` soit réinitialisé. Le script s'arrête
avec une erreur si la box répond `XMO_NO_ERR`.

Avec `--reboot`, le script redémarre la box par l'API et attend l'ouverture du
port 2222. Comptez environ 2 à 5 minutes selon le modèle.

### 3. Connexion SSH

```bash
ssh -i lb_root_key -p 2222 \
  -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa \
  -o StrictHostKeyChecking=no root@BOX_IP
```

Vérification :

```bash
id
cat /etc/root_backup_marker.txt
```

Résultat attendu :

```text
uid=0(root) gid=0(root) groups=0(root)
ROOT_BACKUP_OK
```

Le port 22 n'est pas toujours accessible depuis le LAN. Le port 2222 est
lancé par le watchdog via la crontab.

## Procédure détaillée

La procédure complète, le protocole d'authentification, le format de
sauvegarde, les entrées tar exactes et les réponses d'erreur sont décrits dans
[docs/PROCEDURE.md](docs/PROCEDURE.md).

En résumé :

1. Vérifier que la box répond sur son IP LAN et que l'interface web admin est
   accessible.
2. Lancer le script sans `--apply` pour télécharger la configuration et
   fabriquer la sauvegarde root. Conserver `backup.bin` et
   `backup-cfg.xml` dans un dossier local.
3. Lancer le script avec `--apply`. La box extrait l'archive tar en root dans
   `/tmp/www/download/filestozip`, écrit les fichiers via des liens symboliques,
   puis échoue avec `XMO_INTERNAL_ERR`.
4. Redémarrer la box. Au boot, `crond` lit `/etc/crontabs/root` et lance
   `/etc/root_watchdog.sh`, qui démarre `sshd` sur le port 2222.
5. Se connecter en root avec la clé privée correspondant à la clé publique
   fournie au script.
6. Vérifier `id`, le marqueur `ROOT_BACKUP_OK` et la persistance après un
   second redémarrage.

## Comment ça marche

L'API d'administration de la Livebox expose `restoreFrom`, qui restaure une
sauvegarde de configuration au format `AEAD 10`.

1. L'archive tar contenue dans la sauvegarde est extraite en tant que root dans
   `/tmp/www/download/filestozip`.
2. L'extracteur suit les liens symboliques présents dans l'archive.
3. En créant `customer/dlink_etc -> /etc` puis des fichiers sous
   `customer/dlink_etc/...`, on écrit n'importe quel fichier sous `/etc` en
   root. Le même principe s'applique à `/root` avec
   `customer/dlink_root -> /root`.
4. Une entrée d'abandon (`customer/bad -> /no_such_dir_zz` puis
   `customer/bad/x`) force l'échec de la restauration après l'extraction. La
   box répond `XMO_INTERNAL_ERR` et ne réinitialise pas l'overlay.

Fichiers écrits sur la box :

| Fichier | Rôle |
|---|---|
| `/etc/ssh/sshd_config` | Autorise root par clé publique, écoute sur les ports 22 et 2222 |
| `/root/.ssh/authorized_keys` | Clé publique SSH fournie au script |
| `/etc/crontabs/root` | Lance le watchdog chaque minute |
| `/etc/root_watchdog.sh` | Relance `sshd -D -e -p 2222` si le port 2222 n'écoute pas |
| `/etc/root_backup_marker.txt` | Marqueur `ROOT_BACKUP_OK` |

Le format `AEAD 10` utilise AES-128-CTR et une clé partagée codée en dur,
documentée dans [docs/PROCEDURE.md](docs/PROCEDURE.md). Le script vérifie le
MAC avant de déchiffrer, ne fait aucune écriture hors de la box et ne stocke
pas le mot de passe dans les fichiers de sortie.

## Après le root

- Le root persiste après redémarrage grâce à `crond` et au watchdog.
- Conservez une copie de `backup.bin` et de `root_backup.bin` : une
  restauration de configuration réussie (`XMO_NO_ERR`) réinitialise l'overlay
  et efface les fichiers ajoutés. Il faut alors réappliquer la sauvegarde root.
- Ne modifiez pas le bootloader, les volumes UBI de boot ou
  `permanent_param` sans sauvegarde complète et sans comprendre les risques.
  Une simple erreur dans l'environnement U-Boot peut bloquer la box au boot.
- Le port 2222 est le port fiable. Le port 22 peut être filtré ou non lancé
  selon l'état de l'init.
- Utilisez une clé SSH dédiée et retirez-la de `/root/.ssh/authorized_keys`
  si vous n'avez plus besoin du root.

## Dépannage

### `Authentication failure`

Le mot de passe de l'interface web a peut-être été changé ou réinitialisé.
Vérifiez-le dans l'interface web. Le script utilise l'utilisateur `admin`.

### `getDownloadURI failed` ou `Invalid user session`

Vérifiez l'IP, le port 80 et que l'API répond. Relancez le script. Une session
précédente peut avoir expiré.

### La réponse contient `XMO_NO_ERR`

C'est anormal pour la sauvegarde root. Le script s'arrête sans redémarrer.
L'overlay peut avoir été réinitialisé. Vérifiez la box dans l'interface web et
ne redémarrez pas à l'aveugle.

### Le port 2222 n'ouvre pas

La box peut mettre 2 à 5 minutes à démarrer. Vérifiez que la box répond sur
son IP et que `crond` tourne. Si vous avez déjà un autre accès, vérifiez
`/etc/crontabs/root`, `/etc/root_watchdog.sh` et `/tmp/sshd_boot.log`.

### `Bad permissions` sur la clé privée sous Windows

Corrigez les ACL avec :

```powershell
icacls lb_root_key /inheritance:r
icacls lb_root_key /grant:r "$env:USERNAME:(R)"
```

### `no matching host key type found` ou clé refusée

Ajoutez les options `-o HostKeyAlgorithms=+ssh-rsa` et
`-o PubkeyAcceptedAlgorithms=+ssh-rsa`. Utilisez une clé RSA si le `sshd`
ancien refuse votre clé Ed25519.

### Le script ne trouve pas `Crypto`

Installez `pycryptodome` :

```bash
pip install pycryptodome
```

## Fichiers du dépôt

```text
Livebox-to-root/
  README.md
  LICENSE
  NOTICE
  requirements.txt
  .gitignore
  scripts/
    livebox_root.py        Script prêt à l'emploi
  docs/
    PROCEDURE.md           Procédure complète et détails techniques
    RECHERCHE.md           Historique du travail de rétro-ingénierie
```

## Travail de recherche

L'historique complet de la découverte est dans
[docs/RECHERCHE.md](docs/RECHERCHE.md) : reconnaissance de l'API, protocole
d'authentification MD5, téléchargement et déchiffrement du format `AEAD 10`,
contournement du verrou d'écriture de l'API, découverte de la traversée de
liens symboliques dans `restoreFrom`, astuce de l'entrée d'abandon pour éviter
le reset de l'overlay, persistance root, confirmation sur Livebox Pro V4 et
pistes abandonnées côté bootloader.

**Rappel : le dépôt et la faille n'ont été testés que sur des Livebox Pro V3 et
Livebox Pro V4.**

## Nettoyage et retour en arrière

Depuis un shell root :

```sh
# Retirer le watchdog et la crontab
rm -f /etc/crontabs/root /etc/root_watchdog.sh /etc/root_backup_marker.txt

# Tuer le sshd lancé par le watchdog
killall sshd 2>/dev/null

# Restaurer le sshd_config d'origine depuis le squashfs en lecture seule
cp /opt/squashfs/etc/ssh/sshd_config /etc/ssh/sshd_config

# Retirer la clé autorisée
rm -f /root/.ssh/authorized_keys
```

Les fichiers ajoutés dans l'overlay disparaissent aussi après une
réinitialisation usine ou une restauration réussie du firmware, mais pas après
un simple redémarrage.

## Licence et attribution

Ce dépôt est publié sous licence **Creative Commons Attribution 4.0
International (CC BY 4.0)**. Voir [LICENSE](LICENSE) et [NOTICE](NOTICE).

Cette licence oblige à créditer l'auteur lors de toute réutilisation, copie,
modification ou redistribution :

- nom à créditer : **rootatsblowfr** ;
- lien vers la source :
  https://github.com/rootatsblowfr/Livebox-to-root ;
- indiquer si des modifications ont été apportées ;
- conserver une référence à la licence CC BY 4.0.

Ce dépôt est fourni à titre éducatif pour l'administration de vos propres
appareils. N'utilisez pas cette technique sur un appareil qui ne vous
appartient pas.
