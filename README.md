# PixelVault

PixelVault is an offline-first browser app that stores compressed image bytes directly in the RGB channel values of a lossless PNG. It does not upload files or require an account.

## Features

- Local image selection, resize to at most 1280 × 720, JPEG compression at quality 83.
- RGB pixel payload with a versioned 80-byte header, payload length, flags and SHA-256 integrity check.
- Optional AES-256-GCM encryption using a random 16-byte salt, random 12-byte IV and PBKDF2-HMAC-SHA256 (250,000 iterations).
- Decode, password verification and save recovered JPEG.
- PWA manifest and service worker for offline app-shell caching.

## Important limitations

- The PixelVault PNG is a data container, not an ordinary preview of the source image. Do not resize, crop, edit, screenshot or recompress it: changing RGB values can corrupt the data.
- The format detects corruption with SHA-256 but v1 does **not** implement error correction. Damaged data cannot be repaired.
- The PNG can be larger than the compressed JPEG payload because PNG stores the pixel raster losslessly and includes its own container overhead.
- The source image is resized and converted to JPEG, so the recovered file is the compressed rendition, not a byte-for-byte copy of the original input.
- A lost password cannot be recovered. PixelVault never stores it.
- Very large PNGs may exceed memory/canvas limits on lower-end phones.
- The app makes no external requests; fonts use local system fallbacks.

## Run locally

PWA service workers require a secure context. Use HTTPS hosting or a local development server (localhost). Opening `index.html` directly as a `file://` URL will not enable PWA installation/offline caching.

For a quick local test with Python:

```bash
python -m http.server 8000
```

Then open `http://localhost:8000` on the same device/computer. On Android, use an HTTPS deployment for installation.

## Deploy with GitHub Pages (Android-friendly)

1. Sign in to GitHub and create a new repository named `pixelvault` (Public is simplest for GitHub Pages).
2. On the repository page, choose **Add file → Upload files**.
3. Upload the contents of this project folder (the `index.html`, `styles.css`, `app.js`, `sw.js`, `manifest.webmanifest`, and `icons` folder). Do not upload only the ZIP.
4. Tap **Commit changes**.
5. Open **Settings → Pages**.
6. Under **Build and deployment**, choose **Deploy from a branch**.
7. Choose branch **main**, folder **/(root)**, then **Save**.
8. Wait for the Pages deployment to finish. The site URL will look like `https://YOUR-USERNAME.github.io/pixelvault/`.
9. Open that HTTPS URL in Brave on Android. Visit once while online and wait for the app shell to cache.
10. In Brave, open the browser menu and choose **Add to Home screen** or **Install app** (wording varies). Confirm the install.
11. Test offline: open the installed app once, close it, enable airplane mode, then reopen it.

If you use a repository named `YOUR-USERNAME.github.io`, the URL and `start_url` behavior differ; the supplied relative paths are intended for a project Pages URL such as `/pixelvault/`.

## Format v1

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 4 | ASCII magic `PVLT` |
| 4 | 1 | Version (`1`) |
| 5 | 1 | Flags (bit 0 = AES-GCM encrypted) |
| 6 | 2 | Header size (80, big-endian) |
| 8 | 8 | Payload byte length (unsigned big-endian) |
| 16 | 16 | PBKDF2 salt (zero-filled when unencrypted) |
| 32 | 12 | AES-GCM IV (zero-filled when unencrypted) |
| 44 | 4 | PBKDF2 iteration count (zero when unencrypted) |
| 48 | 32 | SHA-256 of the unencrypted compressed image bytes |
| 80 | variable | Payload bytes (ciphertext + GCM tag when encrypted) |

The header itself is stored in the first 80 red-channel samples, followed by payload bytes in RGB order. Alpha is always 255. Unused channel samples are zero.

## Privacy

There are no external network requests in the app. Image processing, encryption and decoding run locally. The service worker caches same-origin app files only.

## Logic test (Node.js)

Run `node tests/format.test.cjs` to exercise the PVLT header, unencrypted round-trip, AES-GCM round-trip, wrong-password rejection and checksum corruption detection. This tests the format/crypto primitives; browser canvas PNG encoding, Android Brave installation and service-worker offline behavior still require a real browser/device test.


## Integrity check before download

The encoder now reloads the PNG it has just created, reads the RGB byte stream back from the image, and compares every stored byte with the original encoded stream. It also verifies the embedded image SHA-256 value before enabling the download result. If the browser changes any pixel during PNG creation, the app stops and reports the failing byte instead of offering a broken file.

The service-worker cache was bumped to `pixelvault-shell-v2` so an existing installed PWA can replace its older cached app shell on its next successful update.
