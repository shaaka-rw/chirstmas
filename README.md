# Winter Village

## Run locally

Requires Node.js 20.19 or newer. To start the page without configuring MongoDB, run:

```powershell
npm start
```

Then open <http://localhost:3000>. Without `MONGODB_URI`, the server stores letters locally in the ignored `data/letter.json` file.

To use MongoDB Atlas instead, copy `.env.example` to `.env` and replace the placeholders with your Atlas connection string. Use the password for the Atlas **database user**, not your Atlas website login; URL-encode reserved password characters. Do not commit or share `.env`; it is ignored by Git. The app login password is `QUEMY`; change `WINTER_PASSWORD` in `.env` if needed. The database name defaults to `winter_village` and can be changed with `MONGODB_DATABASE`.

Set `PORT` to change the listening port. In production, set `NODE_ENV=production` so the login cookie is marked `Secure`; serve the site over HTTPS.

## Backend behavior

- `POST /api/login` checks the configured password and issues an eight-hour, HTTP-only session cookie. Five incorrect attempts per client address are allowed per 15-minute window.
- `POST /api/letters` requires that session and replaces the current letter in MongoDB or local JSON storage. Messages are limited to 4,000 characters.
- The current letter is returned on the next successful login, replacing the default letter.
- The page, `emotion.mp3`, and `Jinglepiano.mp3` are served by the same server. After a letter is successfully saved, playback switches to `Jinglepiano.mp3`. Do not open `Winter.html` directly from disk; the API requires the server.

## Deploy from GitHub

GitHub stores the source code; deploy the complete Node.js app to Render so the page and its login/letter API share one HTTPS origin.

1. Create a GitHub repository and upload this project. `.gitignore` excludes `node_modules`, `.env`, and `data/`; never commit database credentials or `.env`.
2. Create a MongoDB Atlas database and a database user for the app. Copy its connection URI.
3. In Render, choose **New → Blueprint**, connect the GitHub repository, and deploy the `render.yaml` blueprint.
4. When prompted, set `WINTER_PASSWORD` to a private password and `MONGODB_URI` to the Atlas connection URI. Keep `MONGODB_DATABASE` as `winter_village` unless you want another database name.
5. After deployment, open the `onrender.com` URL shown by Render. The service must stay deployed for the page and API to work.

The deployment uses MongoDB for saved letters because files written to a hosted app's local disk may not persist across restarts or redeploys.
