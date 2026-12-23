# Simple Web Clipboard

A tiny password-protected web clipboard for sharing text between your own devices.
It is a single PHP file, stores one plain-text note, and runs without a database.

## Features

- Password-only login with a 30-day signed session
- PBKDF2-SHA256 password digest; the password is not stored in plaintext
- Automatic saving and three-second cross-device synchronization
- Copy all, clear, change password, logout, dark mode, and mobile layout
- 512 KiB note limit and atomic writes
- Small read-only container with dropped Linux capabilities

## Quick start

Requirements: Docker with Docker Compose.

Linux/macOS:

```sh
chmod +x scripts/setup.sh
./scripts/setup.sh
docker compose up -d --build
```

Windows PowerShell:

```powershell
.\scripts\setup.ps1
docker compose up -d --build
```

Open `http://SERVER_IP:8080/` and enter the password you chose. Clipboard data is
kept in the Docker volume `simple-web-clipboard_clipboard_data`.

## Configuration

The setup script creates `.env`. Useful values are:

| Variable | Default | Purpose |
| --- | --- | --- |
| `WEBCLIP_BIND` | `0.0.0.0` | Host address on which Docker publishes the app |
| `WEBCLIP_PORT` | `8080` | Published host port |
| `APP_PREFIX` | empty | Public URL path, such as `/note` behind a reverse proxy |

To serve the app at `/note/`, set `APP_PREFIX=/note` and preferably set
`WEBCLIP_BIND=127.0.0.1`. An Nginx example is available at
[`docs/nginx-location.conf`](docs/nginx-location.conf).

After editing `.env`, recreate the container:

```sh
docker compose up -d --force-recreate
```

You can change the password from the clipboard page after logging in. The current
password is required, and changing it rotates the session secret so other signed-in
devices are logged out. You can also run the setup script again to reset it. Neither
method deletes the note.

## Backup and removal

Print the current note from the volume:

```sh
docker compose exec web-clipboard cat /data/note.txt
```

Stop the app while preserving data:

```sh
docker compose down
```

Delete the app and its clipboard data:

```sh
docker compose down -v
```

## Security notes

Use HTTPS whenever the service is reachable over the internet. Without HTTPS, the
login password and clipboard contents are not encrypted in transit. The note itself
is stored as plain text in the Docker volume, so do not use it as a password manager.

## License

[MIT](LICENSE)
