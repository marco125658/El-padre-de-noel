# El padre de Noël 🎅

Site de Secret Santa (HTML + petit serveur Ruby/WEBrick).

## Lancer
```bash
cp numeros.exemple.txt numeros.txt   # puis éditer les numéros et le PIN maître
ruby server.rb
```
Ouvrir http://localhost:3000 (ou l'adresse affichée pour les autres appareils du même Wi-Fi).

Pour tester sans numéros de téléphone : `TEST=1 ruby server.rb` (à ne pas utiliser pour le vrai tirage).

## Fichiers
- `server.rb` : serveur et API
- `secret-santa.html` : site
- `photos/` : fond et souvenirs
- `numeros.txt`, `data.json`, `accounts.json`, `messages.json` : données privées, ignorées par Git

## Mettre le site en ligne
Le serveur est prêt pour un hébergeur (Dockerfile + `render.yaml` pour Render). Variables d'environnement :

| Variable | Rôle |
|---|---|
| `NAMES` | prénoms des participants, séparés par des virgules |
| `NUMEROS` | `Prénom;numéro` séparés par `\|` (remplace `numeros.txt`, absent de GitHub) |
| `PIN_MAITRE` | code maître : ouvre tous les comptes et la page `/admin` |
| `DATA_DIR` | dossier du disque persistant (`/data` dans le Dockerfile) |

Sans disque persistant, les tirages, comptes et photos sont perdus à chaque redémarrage. Ne jamais mettre `TEST=1` en ligne.
HTTPS est géré par l'hébergeur ; le serveur ajoute alors l'attribut `Secure` au cookie de connexion.
