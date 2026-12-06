# ETML Portes Ouvertes — Démo Cybersécurité (HTTP vs HTTPS)

> **Usage éducatif uniquement (laboratoire isolé)** — Ce projet est conçu exclusivement pour des démonstrations pédagogiques en réseau isolé lors des Journées Portes Ouvertes de l'ETML. Ne pas déployer en production.

---

## 1. Contenu du dossier du projet

| Fichier / Dossier | Rôle |
| --- | --- |
| `server.py` | Serveur Python 3 sans dépendance externe. Lance en parallèle **HTTP (`8080`)**, **HTTPS (`8443`)** et le moniteur Web temps réel (`/monitor` via SSE). Détecte automatiquement l'IP locale et génère un certificat TLS auto-signé avec SAN (`cert.pem` / `key.pem`) via `openssl` s'il est absent. |
| `index.html` & `style.css` | Faux portail étudiant **ETML — Portail Étudiant & Wi-Fi Campus** avec avertissement de sécurité pour les visiteurs, formulaire `POST /login` et bascule rapide entre **HTTP (`8080`)** et **HTTPS (`8443`)**. |
| `monitor.html` | Moniteur réseau Web style **Wireshark** (`http://localhost:8080/monitor`), avec mise à jour instantanée (SSE), compteurs HTTP/HTTPS, affichage de l'IP locale et vue Hex/ASCII. |
| `Affiches/` | Affiches A3 paysage prêtes à imprimer (HTML + PNG) en version sombre (`affiche.*`) et claire (`affiche_v2.*`). |
| `README.md` / `README.pdf` | Documentation complète de mise en route, dépannage et présentation. |

> **Note GitHub :** Les sauvegardes de machines virtuelles (`Fichiers OVA/*.ova`, ~20 Go) ainsi que les certificats générés (`cert.pem`, `key.pem`) sont exclus du dépôt via `.gitignore`.

---

## 2. Démarrage des machines virtuelles (Oracle VirtualBox)

### Identifiants de connexion des VMs *(labo isolé uniquement — non sécurisé pour la production)*
| Machine virtuelle | Utilisateur | Mot de passe |
| --- | --- | --- |
| **Kali Linux** | `kali` | `kali` |
| **Windows 10** | `admin` | `admin` |

### Option A — Depuis les VMs déjà installées sur le PC
Dans le dossier **`C:\Users\Public\VirtualBox VMs`**, vous trouverez les 2 machines virtuelles (**Kali Linux** et **Windows 10**) :
1. Ouvrez **Oracle VirtualBox**.
2. Cliquez sur **Machine → Ajouter** (`Ctrl + A`) et sélectionnez le fichier de configuration **`.vbox`** de chaque VM *(attention : `.vbox`, pas le disque `.vdi`)*.
3. Normalement, chaque VM est déjà configurée pour le projet et dispose de **snapshots** (instantanés) permettant de revenir en arrière en cas de panne.

### Option B — Restauration depuis les sauvegardes `.ova` (en cas de problème majeur ou sur un nouveau PC)
Les sauvegardes `.ova` des 2 machines virtuelles (Kali et Windows 10) se trouvent dans le dossier **`C:\Users\Public\VirtualBox VMs\Fichiers OVA`** :
1. Dans **Oracle VirtualBox**, cliquez sur **Fichier → Importer un appareil virtuel (`Ctrl + I`)**.
2. Sélectionnez les fichiers `.ova` depuis `C:\Users\Public\VirtualBox VMs\Fichiers OVA` (dossier de destination conseillé lors de l'import : `C:\Users\Public\VirtualBox VMs`).
3. Vérifiez dans **Configuration → Réseau** que les deux VMs sont bien connectées au **même réseau isolé**.

---

## 3. Lancement rapide (sur Kali Linux)

1. Ouvrez un terminal sur Kali et vérifiez son adresse IPv4 (elle est dynamique) :
   ```bash
   ip a
   ```
   *(Notez l'adresse IPv4 de l'interface `eth0`, ex. `192.168.127.129`.)*
2. Placez-vous dans le dossier du projet et lancez le serveur :
   ```bash
   python3 server.py
   ```
   Sortie attendue :
   ```text
   [*] Adresse IP locale détectée : 192.168.127.129
   [*] /monitor restreint à localhost (ajoutez --public-monitor pour l'ouvrir sur le réseau).
   [+] Serveur HTTP   actif sur http://192.168.127.129:8080 (écoute 0.0.0.0:8080)
   [+] Moniteur Web   actif sur http://localhost:8080/monitor
   [+] Serveur HTTPS  actif sur https://192.168.127.129:8443 (écoute 0.0.0.0:8443)
   ```
   *(Options disponibles : `--http-port`, `--https-port`, `--public-monitor`.)*
3. Si `openssl` n'est pas installé ou si le certificat doit être regénéré manuellement :
   ```bash
   openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=portail.etml.local"
   ```

---

## 4. Visualisation des paquets interceptés (sur Kali)

Vous disposez de **deux outils complémentaires** sur Kali pour montrer l'interception aux visiteurs :

### Option 1 — Moniteur Web intégré (recommandé pour la lisibilité)
- Ouvrez le navigateur sur Kali à l'adresse :
  `http://localhost:8080/monitor`
- Les requêtes **HTTP (`8080`)** apparaissent en **rouge** avec le mot de passe en clair et son dump Hex/ASCII.
- Les requêtes **HTTPS (`8443`)** apparaissent en **vert** (`TLSv1.3 — Application Data`) avec des octets chiffrés illisibles.
- Utilisez le bouton **Effacer** pour vider l'écran entre deux groupes de visiteurs.

### Option 2 — Wireshark (outil réseau réel)
1. Lancez Wireshark depuis le terminal Kali :
   ```bash
   wireshark
   ```
   *(ou `sudo wireshark` si les droits de capture sont requis).*
2. Double-cliquez sur l'interface **`eth0`** (et non `lo`).
3. Les informations envoyées depuis la page web se trouvent dans le **dernier paquet reçu** en appliquant les filtres suivants :
   - **Pour voir le mot de passe en clair (HTTP) :**
     ```text
     http.request.method == "POST"
     ```
     *(Cliquez sur le paquet `POST /login` → panneau du bas → **`HTML Form URL Encoded`**.)*
   - **Pour montrer que le trafic HTTPS est chiffré (sans le bruit TLS) :**
     ```text
     tcp.dstport == 8443 && tcp.len > 0 && !tls.handshake && !tls.change_cipher_spec
     ```
     *(Cliquez sur le dernier paquet `Application Data` → **`Transport Layer Security`** → données chiffrées illisibles.)*
   - **Astuce présentation :** appuyez sur `Ctrl + E` (*Continue without saving*) juste avant de cliquer sur « Se connecter » pour avoir un écran totalement propre.

---

## 5. Scénario de démonstration (3 à 5 minutes)

1. **Avant l'arrivée du public (sur Windows 10) :**
   - Ouvrez le navigateur en mode privé (`Ctrl + Shift + N`).
   - Visitez une fois `https://<IP_KALI>:8443` et acceptez l'exception du certificat auto-signé (*Avancé → Continuer vers le site*).
   - Revenez sur `http://<IP_KALI>:8080`.
2. **Test HTTP (« La carte postale ») :**
   - Faites saisir un faux identifiant et mot de passe au visiteur sur `http://<IP_KALI>:8080`.
   - Montrez Kali (`/monitor` ou Wireshark) : le mot de passe est lisible en clair.
   - *Explication :* « En HTTP, vos données voyagent comme une **carte postale** — n'importe qui sur le même Wi-Fi peut les lire. »
3. **Test HTTPS (« L'enveloppe scellée ») :**
   - Cliquez sur le bouton **HTTPS (Port 8443)** en bas de la page et refaites une connexion.
   - Montrez Kali : le paquet est bien arrivé, mais il est illisible (chiffré).
   - *Explication :* « En HTTPS, vos données voyagent dans une **enveloppe scellée** — même interceptées, elles restent incompréhensibles. »
4. **Message de fin (défensif) :**
   - Toujours vérifier la présence de **`https://`** (le cadenas) avant d'entrer un mot de passe, et privilégier un **VPN** ou la 4G/5G sur les Wi-Fi publics.

---

## 6. Problèmes connus & Dépannage rapide

| Problème constaté | Cause & Solution |
| --- | --- |
| **1. Adresse IPv4 dynamique sur les 2 machines** | L'IP peut changer au redémarrage. Vérifiez toujours `ip a` sur Kali (et `ipconfig` sur Windows 10) avant de lancer la démo et mettez à jour l'URL dans le navigateur Windows 10. |
| **2. Additions invités cassées sur Windows 10** | La résolution ne s'adapte pas automatiquement. **Solution :** il suffit d'agrandir / redimensionner manuellement la fenêtre VirtualBox. |
| **3. Problème de `ping` vers Windows 10** | Le pare-feu Windows Defender bloque les paquets ICMP (même s'il a déjà été désactivé plusieurs fois, il peut se réactiver). **À noter :** même si le `ping` vers Windows 10 échoue, le site HTTP/HTTPS sur Kali (`8080`/`8443`) fonctionne quand même. Pour réautoriser le ping : vérifier le Pare-feu Windows Defender. |
| **4. Avertissement « Certificat TLS non valable »** | Normal : `server.py` utilise un certificat **auto-signé** pour le lab local. Cliquez sur **Avancé → Continuer vers le site** sur Windows 10 **avant** la présentation. |
| **5. VirtualBox cherche un ancien chemin de VM** | Clic droit sur la VM → **Supprimer → Supprimer uniquement** *(NE PAS supprimer les fichiers)*, puis **Machine → Ajouter** le fichier `.vbox` depuis `C:\Users\Public\VirtualBox VMs`. |
