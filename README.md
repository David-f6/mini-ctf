# Mini-CTF

Treize missions à résoudre dans un terminal, sur un labo réseau simulé.

**[Essayer en ligne](https://david-f6.github.io/mini-ctf/)**

## Les missions

- **Réseau** : enregistrement TXT, transfert de zone, port caché, résumé de routes, SNMP et mot de passe Cisco, liste d'accès, capture HTTP, exfiltration ICMP, voisin OSPF
- **Web** : cookie modifiable, injection SQL
- **Crypto** : XOR, RSA

## Le terminal

`dig`, `nmap`, `nc`, `curl`, `snmpwalk`, `tcpdump -r`, `ipcalc`, `grep`, `cut`, `sort`, `base64`, `xxd`… avec tubes, guillemets, complétion et historique.

## À savoir

- Aucun vrai serveur n'est contacté : tout le labo tient dans la page
- Les outils ne gèrent qu'une partie des options des vrais
- Les réponses sont vérifiées par empreinte SHA-256. Le contenu du labo est seulement brouillé, donc lisible par quelqu'un qui fouille le code
- **Attention, `tests/engine.test.js` montre les solutions**

## Lancer

Ouvre `index.html` dans un navigateur. Il n'y a rien à installer.

Pour les tests, avec Node 22 : `node --test tests/engine.test.js`

## Mettre en ligne

Dans Settings, Pages, choisis « GitHub Actions » comme source. Chaque push sur `main` lance les tests, puis publie le site.
