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
