# Запуск SayMe на сервере в Казахстане и публикация в сторах

## 1. Сервер в Казахстане (требование Закона РК № 94-V)
1. Арендуйте Ubuntu 24.04 VPS в **PS.kz** или **Hoster.kz** (минимум 2 GB RAM, 20 GB SSD).
2. Купите домен `.kz` / `.com` и направьте A-запись `@` и `www` на IP вашего VPS.
3. На сервере установите Go, Nginx и Certbot:
   ```bash
   sudo apt update && sudo apt install -y nginx certbot python3-certbot-nginx postgresql
   ```
4. Скопируйте проект в `/opt/sayme`, соберите бинарник:
   ```bash
   cd /opt/sayme
   go build -o sayme-server .
   ```
5. Создайте `/opt/sayme/.env` с **новыми (перевыпущенными)** ключами:
   - `DEV_MODE=false`
   - `AUTH_SECRET=<длинный случайный ключ>`
   - `ADMIN_EMAIL=kadirbekbeka2012@gmail.com`
   - `GROQ_API_KEY=<новый ключ Groq>`
   - `RESEND_API_KEY=<новый ключ Resend>`
   - `RESEND_FROM=SayMe <no-reply@вашдомен.kz>`
6. Включите сервис и SSL:
   ```bash
   sudo cp deploy/sayme.service /etc/systemd/system/sayme.service
   sudo systemctl enable --now sayme
   sudo cp deploy/nginx.conf /etc/nginx/sites-available/sayme
   sudo ln -s /etc/nginx/sites-available/sayme /etc/nginx/sites-enabled/
   sudo nginx -t && sudo systemctl reload nginx
   sudo certbot --nginx -d вашдомен.kz -d www.вашдомен.kz
   ```

## 2. Настройка почты в Resend
В кабинете Resend добавьте ваш домен и внесите выданные DNS-записи (SPF / DKIM / DMARC) у регистратора домена. После статуса **Verified** письма с кодами будут доходить всем пользователям.

## 3. Мобильные приложения (Google Play и App Store)
- **Android (`.aab` для Google Play):** используйте Capacitor (`npx cap add android`), соберите подписанный `.aab` в Android Studio и загрузите в Google Play Console ($25 разово).
- **iOS (`.ipa` для App Store):** используйте Capacitor (`npx cap add ios`), откройте проект в **Xcode на Mac** и отправьте через Apple Developer Program ($99/год).
- В анкетах Apple / Google укажите публичные ссылки:
  - Privacy Policy: `https://вашдомен.kz/privacy`
  - Terms of Use: `https://вашдомен.kz/terms`
