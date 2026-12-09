# hkm-plugin-storage

> HKM Kernel plugin — provides **`storage.local`**.
> Part of the [HKM Kernel](https://github.com/AlfaCode-Team/hkm-kernel) Gated Demand Architecture framework.

[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)
![PHP](https://img.shields.io/badge/PHP-8.4%2B-777bb4)

## Install

```bash
composer require alfacode-team/hkm-plugin-storage
# or, from a project:
hkm plugins add storage
```

## Capability

Provides `storage.local` — the kernel `StoragePort` (and its optional
`RangeReadableStorage` and `ResumableStorage` capabilities) on the local disk or
any S3-compatible bucket, with optional encryption at rest.

## S3-compatible providers

`STORAGE_DRIVER=s3` with `STORAGE_S3_BUCKET`, `STORAGE_S3_REGION`,
`STORAGE_S3_KEY`, `STORAGE_S3_SECRET`, and `STORAGE_S3_ENDPOINT` /
`STORAGE_S3_PATH_STYLE` for anything that is not AWS.

Two switches exist for providers that are compatible but not identical to S3:

| Variable | Use |
|---|---|
| `STORAGE_S3_ACL=false` | the provider has no object ACLs — the `ACL` parameter is dropped from every command |
| `STORAGE_S3_CHECKSUM=when_required` | the provider rejects `x-amz-checksum-*` headers on single-part uploads |

MEGA S4 needs both:

```dotenv
STORAGE_DRIVER=s3
STORAGE_S3_BUCKET=my-bucket
STORAGE_S3_REGION=eu-central-1
STORAGE_S3_ENDPOINT=https://s3.eu-central-1.s4.mega.io
STORAGE_S3_PATH_STYLE=true
STORAGE_S3_ACL=false
STORAGE_S3_CHECKSUM=when_required
```

## Moving existing files into a bucket

`storage:migrate` copies everything under `STORAGE_ROOT` into the configured
bucket under the same keys, so rows that already reference a file keep working
after the switch. Run it while `STORAGE_DRIVER` is still `local`:

```bash
hkm storage:migrate --dry                  # what would be copied
hkm storage:migrate                        # copy (safe to re-run; same-size objects are skipped)
hkm storage:migrate --prefix=submissions   # one sub-tree
hkm storage:migrate --from=/srv/old/root   # a root other than STORAGE_ROOT
```

Local files are never deleted, so switching back to `local` remains a working
rollback. Run it once more just before setting `STORAGE_DRIVER=s3` to pick up
anything uploaded in between.

## Resumable uploads

Both adapters implement the kernel's optional `ResumableStorage`. A consumer checks
`instanceof` and falls back to `storeStream()` when it is absent.

```php
if ($storage instanceof ResumableStorage) {
    $id = $storage->createUpload('movie.mp4', 'videos', totalSize: $size);   // authorise the caller first
    $received = $storage->appendChunk($id, $offset, $bytes);                 // returns the next offset
    $path = $storage->completeUpload($id);                                   // atomic; nothing visible before
}
```

After a dropped connection the client asks `uploadedBytes($id)` and resumes from
there. Re-sending a chunk that already arrived is harmless.

| What | How |
|---|---|
| Sessions | `CachePort`, sliding TTL `STORAGE_UPLOAD_TTL` (default 86400 s) — each accepted chunk restarts it |
| Local data | one part file under `<root>/.resumable/`, renamed onto the final path |
| S3 data | multipart upload; every chunk except the last must be at least 5 MiB |
| Cleanup | `hkm storage:uploads:purge` (count) / `--commit` (release) — run it from cron |

**An abandoned upload expires, but only half of it expires by itself.** The cache
forgets the session; the chunk bytes stay on disk (or, on S3, as an unfinished
multipart upload that is billed and appears in no listing) until the sweep runs.
Schedule `storage:uploads:purge --commit`, and on S3 add a bucket lifecycle rule
`AbortIncompleteMultipartUpload`.

**The upload id is not an authorisation.** It is an unguessable handle, and whoever
holds it can append to the object. Bind it to the user in your own code.

The adapter needs a `CachePort`. Without one the methods throw a message saying so
(a per-process array would lose the session on the next request).

## Encryption at rest

```dotenv
STORAGE_ENCRYPT=true
STORAGE_ENCRYPT_KEY_VERSION=1
```

Off by default. Needs an `EncryptionPort` — declare `crypto.services` in the
consuming module's `requires[]`, or bind one in `withPorts()`. With none the
storage **refuses to build** rather than storing plaintext.

It applies to the one bucket (or local root) this plugin is configured for. A
project with several buckets wraps the ones it wants:
`new EncryptingStorage($inner, $encryptionPort, 'v1')`.

What you give up, because the inner adapter only sees ciphertext:

- no `RangeReadableStorage` (a consumer falls back to `readStream()`);
- `visibility` is ignored — everything is private;
- `temporaryUrl()` throws; stream the plaintext through the application;
- ciphertext is about **1.8x** the plaintext (the port returns base64 of JSON of
  base64). Fine for documents; a poor fit for bulk media.

Resumable uploads into an encrypted bucket work: each chunk is encrypted as it
arrives, so no plaintext is ever staged. On S3 send chunks of at least 4 MiB so the
encrypted frame clears S3's 5 MiB part minimum.

### Rotating the key

The `EncryptionPort` owns the key and cannot say which one produced a payload, so
the plugin records a **label** in each object (`STORAGE_ENCRYPT_KEY_VERSION`). The
label is what you say the current key is called; nothing checks that the two agree.

1. Set `APP_KEY_PREVIOUS` to the old key and `APP_KEY` to the new one. The encrypter
   decrypts with either, so nothing is unreadable.
2. Change `STORAGE_ENCRYPT_KEY_VERSION` to a new label. New writes use it.
3. `hkm storage:rekey` — **counts** what would change. Writes nothing.
4. `hkm storage:rekey --verify` — decrypts every such object end to end. Still writes nothing.
5. `hkm storage:rekey --commit` — re-encrypts. Interrupted? Run it again; it only
   touches what the last run missed. `--after=<key>` skips the keys already done and
   `--prefix=docs/` limits the walk.
6. `hkm storage:rekey` once more. Only when it reports **nothing left and no
   failures** is it safe to drop `APP_KEY_PREVIOUS`.

An object that will not decrypt is reported and left exactly as it is; a copy is
proved to decrypt to the same bytes before it replaces anything; an object a client
rewrote while the command was running is skipped. The window between that check and
the write is small but not zero — run it while the keys it touches are quiet if that
matters.

### Turning it on for a bucket that already has files

```dotenv
STORAGE_ENCRYPT=true
STORAGE_ENCRYPT_PLAINTEXT_READS=true     # temporarily: old files are still plaintext
```

then `hkm storage:rekey --commit` (it encrypts them), then set
`STORAGE_ENCRYPT_PLAINTEXT_READS=false`. Leaving it on means anyone who can write to
the bucket, without any key, can replace an object with content of their choosing and
have it served as genuine.

## Verified and not verified

**Verified** — by tests in this repository, against the local disk and the AWS SDK's
`MockHandler`:

- chunk assembly, retries, gaps, straddles, overruns, completion short of the
  declared size, replacement of an existing object, and a part file left ahead of
  the session by a crash;
- an abandoned session expires (the cache clock is moved, not slept), a progressing
  one is never cut off, and the sweep removes dead chunk data and spares live data;
- the S3 command sequence and parameters, the early refusal of a short part, the
  parts reconciliation at completion, `NoSuchUpload` handling and the abort sweep;
- encrypted objects at every frame boundary, and refusal of a flipped byte, a
  dropped final frame, a cut frame, reordered, duplicated and spliced frames,
  trailing bytes, an edited key-version label and a hostile frame length;
- an object written under a rotated-away key version stays readable, a dry run
  writes nothing, a rewrite leaves the object readable with only the new key, and
  rotation also works against the real `AesEncrypter` from `hkm-plugin-crypto`;
- `storage:rekey` and `storage:uploads:purge` run through the real kernel
  (`CliPipeline`) via `hkm-plugin-ground`.

**Not verified:**

- **Nothing here touched a real S3, MinIO or any S3-compatible service.** The S3
  responses in the tests are written from the API reference, not captured. Multipart
  behaviour against a real bucket, including each provider's own minimum part size,
  is unproven.
- Concurrent writers: two simultaneous requests for the same upload are serialised
  by a `CachePort` lock, which was exercised only against an in-memory fake.
- Behaviour under OpenSwoole.
- Large objects: the tests go up to a few MiB; nothing was measured at gigabytes, and
  the memory bound (one frame at a time) is by construction rather than measured.
- Key material in logs outside this plugin: exception messages raised here carry no
  key material, ciphertext or the port's own text, but a log line written by a caller
  or a third-party `EncryptionPort` is not under this plugin's control.

## Documentation

- [Kernel guides](https://github.com/AlfaCode-Team/hkm-kernel/tree/main/docs/guides) — the framework contracts this plugin builds on.

## License

MIT — see [LICENSE](LICENSE).
