# Syncora Android project — Worker v2 integration

This project is wired to the supplied `worker.bundle.js` v2.

## Worker URL
`https://syncora-chunk-manager.ahamedsujon495.workers.dev`

If the Worker URL changes, update `BASE_URL` in:
`app/src/main/java/com/example/telegrambackup/SyncoraWorkerClient.kt`

## PIN behavior
- A wrong PIN silently opens the phone's Android Settings app; it does not open Notepad or show a Wrong PIN message.

## Activation flow
- PIN success opens `ActivationActivity`.
- First activation: `POST /activate` with `code` and a persistent app-generated `device_id`.
- On later launches: `POST /verify` to renew the 30-day bearer token.
- Chunk API requests use `Authorization: Bearer <token>`.
- The app never embeds `ADMIN_SECRET` or `TOKEN_SECRET`.
- A cached, unexpired token permits offline app entry; license status is rechecked when online.

## Chunk flow
- Files up to 45 MiB upload directly to Telegram; no Chunk API request is made.
- Larger files are divided using deterministic content-defined chunking (5 MiB minimum, ~32 MiB target, 45 MiB maximum).
- The app calculates SHA-256 for the complete file and each chunk.
- It registers the file, sends the manifest, checks each chunk, claims missing/failed chunks, uploads each chunk to Telegram, then confirms with Telegram `file_id` and `message_id`.
- `UNKNOWN` chunks are not blindly retried; the app pauses that file rather than risk an automatic duplicate.
- The Worker never receives file bytes. Bytes go from Android directly to Telegram.
- A successful file status is required before the app treats a Vault copy as eligible for deletion.

## Backup / Vault behavior
- The first successful MediaStore baseline is established when the backup service first has storage access. Files already present at that point are not copied to the private Vault.
- New files observed while online are uploaded directly from their source URI.
- New files observed while offline are copied once to `filesDir/pending_uploads`.
- If free space is insufficient or copying fails, the original remains untouched and the file is retried on a later scan.
- When internet returns, Vault files are processed before the ordinary MediaStore backlog.
- Only the private Vault copy is deleted after confirmed upload; original source files are never deleted.
- Because Android MediaStore timestamps/visibility vary by device, files created before the first successful baseline but after installation may be treated conservatively as existing files and will not be Vault-copied.

## D1 schema note
`worker-v2-schema-reference.sql` documents the columns expected by the supplied v2 Worker. It is a reference only. Do not run it blindly against an existing production D1 database. The older schema using `CONFIRMED`, `size`, and `telegram_file_id` does not match Worker v2, which uses `SUCCESS`, `size_bytes`, and `telegram_ref`.

## Build
The repository includes a GitHub Actions workflow under `.github/workflows/build.yml`. Push the project to GitHub and run the workflow to build the debug APK.


## Cloudflare Worker source

The only Worker source included in this package is `cloudflare-worker/worker.js`,
copied from the newly supplied `worker.bundle.js`. Do not deploy or merge any
previous Worker implementation or previous SQL schema.

The Android app's `SyncoraWorkerClient.kt` calls the Worker API routes:
`/activate`, `/verify`, `/api/files/register`, `/api/files/manifest`,
`/api/files/status`, `/api/chunks/check`, `/api/chunks/claim`,
`/api/chunks/confirm`, `/api/chunks/unknown`, and `/api/device/register`.

Cloudflare configuration expected by the supplied Worker:
- D1 binding: `DB`
- Secrets: `ADMIN_SECRET`, `TOKEN_SECRET`
- Optional variables are documented in the Worker source header.

Use the database structure required by this exact Worker source. This package
intentionally does not include the previous Worker SQL schema, because it is
not being reused.
