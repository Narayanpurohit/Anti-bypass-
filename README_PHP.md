# Anti Bypass PHP + MySQL

This branch is a shared-hosting PHP application with a browser-based first-run installer. See README.md for setup, account roles and migration notes.

Runtime requirements: PHP 8.1+, MySQL/MariaDB, PDO MySQL, cURL, OpenSSL and Apache mod_rewrite.


## Standalone installer (shared hosting)

1. Upload all project files into the website document root (usually `public_html`).
2. Create a MySQL database and database user in cPanel, then grant the user privileges on that database.
3. Open `https://your-domain.example/install.php` directly. The installer uses direct PHP requests to `/install.php?action=...` and does not depend on `index.php` route rewriting.
4. Enter the database details and click **Test Database & Continue**. Then create the initial administrator account.
5. On success, the installer creates `config.php` and redirects to `/dashboard`.

If `/install.php` itself returns an Nginx 404, confirm that `install.php` is uploaded to the actual document root and that the hosting provider has PHP enabled for that directory. `.htaccess` rules do not configure Nginx. Do not share your database password in support messages. After installation, keep `config.php` private; the installer automatically refuses to run again when it detects an existing user account.
