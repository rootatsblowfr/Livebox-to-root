# Travail de recherche et historique

> Ce document résume le travail de rétro-ingénierie qui a mené au root des
> Livebox Pro V3 et V4. **Les tests ont été réalisés uniquement sur des
> Livebox Pro V3 (SG91170048) et Livebox Pro V4 (SG91160118)**, sur des
> appareils de test personnels. Aucun autre modèle n'a été validé.

## 1. Point de départ

Objectif : obtenir un accès root SSH sur une Livebox Pro Sagemcom sans
modifier le bootloader ni le firmware signé.

Contraintes :

- pas de matériel supplémentaire, pas de soudure, pas d'accès UART ;
- accès uniquement au réseau local et à l'interface web ;
- préserver la possibilité de redémarrer normalement la box.

## 2. Reconnaissance de l'interface web

L'interface web est une application GWT servie sur le port 80. Les requêtes
d'administration passent par une API JSON :

```text
POST http://<IP>/cgi/json-req
```

Le corps est un formulaire avec un champ `req` contenant du JSON. Les actions
utilisent des chemins TR-069/XMO comme `Device/DeviceInfo` ou
`Device/DeviceInfo/VendorConfigFile`.

L'authentification est un challenge MD5 :

```text
md5pass  = md5(password)
ha1      = md5("admin:" + nonce + ":" + md5pass)
auth-key = md5(ha1 + ":" + request_id + ":" + cnonce + ":JSON:/cgi/json-req")
```

Le namespace `ft` et les options `context-flags` sont nécessaires pour obtenir
une session valide. Une fois la session ouverte, l'API renvoie un identifiant
et un nonce utilisés pour signer les requêtes suivantes.

## 3. Téléchargement et déchiffrement de la sauvegarde

La méthode `getDownloadURI` sur `Device/DeviceInfo/VendorConfigFile` renvoie
une URL `/download/<token>/<id>/...` permettant de récupérer la sauvegarde de
configuration.

Le fichier commence par la magie `AEAD 10\0`. L'analyse du format a montré :

- un en-tête de 48 octets avec la taille totale, la taille de l'AD, un IV de
  16 octets et un MAC de 16 octets ;
- une AD ASCII `default` ;
- un chiffrement AES-128-CTR avec une clé de 16 octets codée en dur ;
- un MAC `sha256(header[0:0x20] + KEY + AD + ciphertext)[:16]`.

Le texte clair est un flux `gzip` contenant une archive `tar`. L'archive
contient un fichier `tmp/www/download/filestozip/backup-cfg.xml.user` et des
dossiers audio vides.

La clé et la structure correspondent à celles documentées publiquement pour
d'autres Livebox/Sagemcom de la même famille. Le MAC a été vérifié sur les
sauvegardes des Livebox Pro V3 et V4 : la clé est donc confirmée sur ces deux
modèles.

## 4. Verrou d'écriture de l'API

Les méthodes classiques de modification de configuration (`setValue`,
`addChild`) sont bloquées sur ces box par un verrou de type requête de debug ou
box non provisionnée. Plusieurs pistes ont été testées sans succès :

- écriture directe de valeurs XML via `setValue` et `addChild` ;
- tentatives de traversée de chemins ou d'injection XML dans les requêtes de
  configuration ;
- recherche de services réseau supplémentaires (telnet, SSH, serveurs de
  fichiers) ;
- chargement de firmware non signé par les interfaces classiques.

La seule opération privilégiée qui restait accessible était la restauration de
configuration : `restoreFrom`.

## 5. Découverte de la traversée de liens symboliques

Le serveur de restauration extrait le `tar` de la sauvegarde en tant que root
dans :

```text
/tmp/www/download/filestozip
```

L'extracteur suit les liens symboliques présents dans l'archive. En plaçant un
lien `customer/dlink_etc -> /etc` puis des fichiers sous
`customer/dlink_etc/...`, l'extraction écrit les fichiers cibles sous `/etc`
avec les droits root.

Même principe pour `/root` avec `customer/dlink_root -> /root`.

Les entrées `../..` et les liens physiques n'ont pas permis d'écriture
arbitraire sur les firmwares testés. Les liens symboliques, eux, sont suivis.

## 6. Le piège de la restauration réussie

Un premier problème est apparu : quand `restoreFrom` réussit (`XMO_NO_ERR`),
l'overlay `/opt/filesystem2/rootfs` est réinitialisé. Les fichiers ajoutés
dans `/etc` et `/root` sont perdus au redémarrage, et les clés d'hôte SSH sont
régénérées.

La solution a été d'ajouter volontairement une entrée invalide à la fin de
l'archive :

```text
customer/bad -> /no_such_dir_zz   (lien symbolique)
customer/bad/x                    (fichier sous ce lien)
```

L'extraction écrit d'abord tous les fichiers utiles, puis échoue sur
`customer/bad/x`. La box répond `XMO_INTERNAL_ERR` et ne réinitialise pas
l'overlay. Les fichiers root restent en place.

C'est le comportement par défaut du script : l'échec `XMO_INTERNAL_ERR` est
attendu et souhaité.

## 7. Lecture de fichiers et écriture arbitraire

Le même mécanisme donne aussi une primitive de lecture :

1. `getDownloadURI` avec un nom unique crée une URL de téléchargement pour un
   fichier temporaire ;
2. une restauration avortée remplace ce fichier par un lien symbolique vers un
   fichier cible ;
3. le GET HTTP renvoie le contenu de la cible.

Cette primitive a servi à inspecter le système de fichiers avant d'écrire les
fichiers root : `/etc/passwd`, `/etc/ssh/sshd_config`, `/etc/init.d/sshd`,
`/etc/init.d/cron`, `/etc/issue`, etc.

## 8. Persistance du root

Pour conserver l'accès après redémarrage sur les firmwares testés :

- `/etc/ssh/sshd_config` autorise `root` et `supportssh` par clé publique et
  écoute sur les ports 22 et 2222 ;
- `/root/.ssh/authorized_keys` contient la clé publique de l'utilisateur ;
- `/etc/crontabs/root` lance `/etc/root_watchdog.sh` chaque minute ;
- `/etc/root_watchdog.sh` vérifie que le port 2222 écoute et relance
  `/usr/sbin/sshd -D -e -p 2222` sinon ;
- `/etc/root_backup_marker.txt` contient `ROOT_BACKUP_OK` pour vérifier que la
  sauvegarde root a bien été appliquée.

Sur la Livebox Pro V3, le `sshd` lancé par l'init recevait un signal et
s'arrêtait ; le watchdog a été ajouté pour relancer un `sshd` dédié sur le port
2222. Sur la Livebox Pro V4, le même mécanisme fonctionne : le port 2222 est
ouvert environ 145 secondes après le début du reboot.

Le root a été vérifié après un redémarrage complet sur les deux modèles.

## 9. Confirmation sur Livebox Pro V4

La Livebox Pro V4 utilise une version plus récente du même système :

- noyau Linux 2.6.28.8 ;
- firmware SG91160118 (build 2017) ;
- API JSON et format de sauvegarde `AEAD 10` identiques ;
- même structure de restauration et même faille de suivi des liens
  symboliques.

La sauvegarde root et le script ont été appliqués sans modifier le bootloader,
l'IPL, U-Boot, `permanent_param` ou les volumes signés. Le root SSH sur le port
2222 a été obtenu et vérifié après reboot.

## 10. Pistes bootloader et OpenWrt explorées (hors périmètre root)

En parallèle du root, la chaîne de boot a été étudiée dans l'espoir de lancer
un noyau non signé. Ces travaux ne font pas partie de ce dépôt et ne sont pas
nécessaires pour rooter la box. Ils ont surtout montré les limites à ne pas
franchir :

- U-Boot vérifie la signature GSDF/RSA des images `operational` avec `sb3` ;
- le noyau vendor 2.6.28.8 n'a pas kexec ;
- `secondaryboot` charge U-Boot depuis le volume UBI `uboot` sans vérification
  GSDF, mais le chemin de boot reste fragile ;
- un volume UBI `bootenv` non signé a été testé sans être pris en compte par
  U-Boot sur les firmwares testés ;
- une modification de l'environnement par défaut de U-Boot a été vue active,
  mais une valeur invalide de `part_main` a bloqué une box en U-Boot, sans
  accès réseau.

Conclusion : pour rooter, rester strictement dans l'overlay via la faille
`restoreFrom`. Ne pas toucher au bootloader sans sauvegarde complète, dump
préalable et procédure de récupération matérielle (UART ou programmateur NAND).

## 11. Chronologie résumée

1. Reconnaissance de l'interface web et de l'API `/cgi/json-req`.
2. Récupération de la sauvegarde de configuration et analyse du format
   `AEAD 10`.
3. Déchiffrement et validation de la clé et du MAC.
4. Échec des écritures classiques via `setValue` et `addChild`.
5. Découverte de l'extraction `tar` en root dans `restoreFrom`.
6. Mise au point de l'écriture arbitraire par liens symboliques.
7. Ajout de l'entrée d'abandon pour empêcher le reset de l'overlay.
8. Mise en place de la persistance par crontab et watchdog.
9. Confirmation de la même faille sur Livebox Pro V4.
10. Nettoyage et rédaction du script et de la documentation.

## 12. Limites et éthique

- Testé uniquement sur Livebox Pro V3 et Livebox Pro V4.
- Aucune garantie sur les autres modèles, versions ou opérateurs.
- La faille permet une écriture root locale : à signaler à l'opérateur ou au
  fabricant si vous le souhaitez, mais n'utilisez jamais cet outil sur un
  appareil qui ne vous appartient pas.
- Conservez toujours une sauvegarde de la configuration et des partitions de
  boot avant toute autre expérimentation.
