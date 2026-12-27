# Подпись Android Release APK

Release-сборка включается автоматически в GitHub Actions только после добавления четырёх Repository Secrets. Debug-сборка продолжает собираться без них.

## 1. Создать ключ на Android через Termux

Установите Java и создайте ключ. Введите пароль, который сможете сохранить надёжно. Не отправляйте его в чат и не коммитьте файл ключа в GitHub.

```bash
pkg update
pkg install openjdk-17
keytool -genkeypair -v -keystore aurex-release.jks -alias aurex -keyalg RSA -keysize 2048 -validity 10000
```

Сохраните `aurex-release.jks` и пароль в двух независимых безопасных местах. Потеря ключа может лишить возможности выпускать обновления приложения с той же подписью.

## 2. Получить Base64 ключа

В каталоге, где лежит keystore:

```bash
base64 aurex-release.jks | tr -d '\n'
```

Скопируйте получившуюся длинную строку. Не публикуйте её и не отправляйте в переписку.

## 3. Добавить GitHub Secrets

Откройте репозиторий → **Settings → Secrets and variables → Actions → New repository secret**. Создайте:

| Secret | Значение |
|---|---|
| `AUREX_KEYSTORE_BASE64` | Base64-строка из шага 2 |
| `AUREX_KEYSTORE_PASSWORD` | пароль keystore |
| `AUREX_KEY_ALIAS` | `aurex` |
| `AUREX_KEY_PASSWORD` | пароль ключа |

Не добавляйте пароли или keystore в файлы проекта, Issues, Actions logs или обычные GitHub Variables.

## 4. Запустить сборку

Откройте **Actions → AUREX AI Android build → Run workflow** и запустите workflow для ветки `main`. После успешного завершения скачайте артефакт **AUREX-AI-signed-release-APK**.

В текущем workflow Release APK получает versionName `0.4.1` и versionCode `41`. Перед последующими публикациями versionCode должен увеличиваться.

## Важно

- Никогда не теряйте исходный keystore: все будущие обновления должны быть подписаны тем же ключом.
- Если приложение уже было опубликовано с другой подписью, этот ключ нельзя произвольно заменить.
- Успешная сборка не заменяет проверку APK на реальном Android-устройстве и требования RuStore.
