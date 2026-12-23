# Deploy guide (do the steps in this order)

## 0. Back up first
    mysqldump -u root -p cyber_awareness_portal > backup_before_changes.sql
(XAMPP/phpMyAdmin: Export tab, Quick, Go.)

## 1. Update the database
Run these two files in order (phpMyAdmin: SQL tab, paste, Go):
1. `migrations/001_schema_upgrade.sql`   - safe, only adds two tables.
2. `migrations/002_remove_demo_data.sql` - DELETES the 6 fake @harbourlogistics.co.nz users and their attempts.
   Skip it if you want to keep the demo data, but never go live with it: those accounts all use the password `admin123`.

## 2. Create a limited database user (not root)
    CREATE USER 'portal_app'@'%' IDENTIFIED BY 'a-long-random-password';
    GRANT SELECT, INSERT, UPDATE, DELETE ON cyber_awareness_portal.* TO 'portal_app'@'%';

## 3. Set up the app
    npm ci --omit=dev
    cp .env.example .env        (Windows: copy .env.example .env)
Fill in `.env`. Generate the session secret with:
    node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"

## 4. Replace the admin account (kills the admin123 password)
Put `ADMIN_EMAIL` and `ADMIN_PASSWORD` (12+ characters) in `.env`, then:
    npm run create-admin
Then DELETE those two lines from `.env`.
Also DELETE the old `seed.js`. It would add unrelated demo modules and a new admin123 login.

## 5. Start
    npm start
Put it behind HTTPS (Render, Railway, Fly, Nginx + Let's Encrypt, Cloudflare). Set `TRUST_PROXY=1`
and `APP_URL=https://your-domain`. Without HTTPS nobody can log in, because the session cookie is Secure.
Keep it running with a process manager (pm2, systemd) or your host's built-in one.
Health check URL: `/healthz`.

## 6. Check after deploy
- https://your-domain/site.html loads and signup works (password 10+ characters)
- Admin login works, and `admin123` does not
- Password reset email arrives (needs the SMTP_* settings)
- `https://your-domain/.env` and `/server.js` return 404
