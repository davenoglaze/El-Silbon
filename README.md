# El Silbón

The whole website and game, plus a small server that adds sign-ups with passwords, saved players, friends, the leaderboard, matchmaking and live servers.

## Try it on your computer

1. Install Node.js 18 or newer from https://nodejs.org
2. In this folder run:

       npm install
       npm start

3. Open http://localhost:8080

Other people on your Wi-Fi can open it with your computer's address in place of `localhost`.

## Put it on the internet with Railway

Works from a phone or a computer. You need a free GitHub account and a Railway account.

1. On github.com make a new repository, choose "uploading an existing file", and upload every file from this folder. Commit.
2. On railway.com choose New Project, then GitHub repo, and pick that repository.
3. Add a volume to the service with the mount path `/data`. Accounts are saved there. Without it they are wiped on every update.
4. In the service's Settings, under Networking, generate a domain. That address is your website.
5. For your own domain, buy one from any registrar and add it as a custom domain in the same place.

Other hosts that run Node.js or a Dockerfile and allow WebSockets work too. Point `DATA_DIR` at a permanent disk, and set `TRUST_PROXY=1` if the host sits in front of the server (Railway and Render are detected for you). File-only hosts such as GitHub Pages won't work. Run one copy of the server, not several, and back up `db.json`.

## Good to know

- Passwords are stored only as salted scrypt hashes. There is no email, so a forgotten password can't be reset.
- One player's browser runs each night for everyone in it, so a determined cheater could cheat in their own server. Scores are capped on the server.
- The 3D library (three.js) and the fonts load from jsDelivr and Google Fonts.

## Credits

People and clothes built from MakeHuman (CC0). Scanned materials and furniture from Poly Haven, ambientCG and CC0 Textures (CC0). Trees grown with EZ-Tree (MIT). 3D by three.js (MIT).
