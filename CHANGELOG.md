# Changelog

All notable changes to `hkm-plugin-storage` are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.4.0] — 2026-12-09
> **Release blocker.** `LocalStorageAdapter` and `S3StorageAdapter` now
> `implements ResumableStorage`, an interface that exists only in a kernel newer
> than 1.19.0. On the kernel this manifest currently allows (`^1.19.0`) the plugin
> fatals at autoload. Raise `module.json` `"kernel"` to the release that ships
> `ResumableStorage` before tagging this.

### Added

- **Resumable uploads** — both adapters implement the kernel's optional
  `ResumableStorage` capability: `createUpload`, `appendChunk`, `uploadedBytes`,
  `completeUpload`, `abortUpload`. Chunks are addressed by byte offset and applied
  in order; a retry of a chunk already received is acknowledged without being
  written twice; a gap, a straddling chunk or an overrun is refused. Nothing is
  visible at the final path until `completeUpload()`.
  - **Local:** chunks are appended to one part file under `<root>/.resumable/` and
    renamed onto the final path on completion.
  - **S3:** mapped onto multipart upload. Part numbers follow chunk order,
    completion names the parts S3 itself reports via `ListParts`, and a non-final
    chunk under S3's 5 MiB minimum is refused immediately when the total size was
    declared, instead of at completion after every byte has been sent.
- **Abandoned uploads expire.** Session state lives in the `CachePort` under a
  sliding TTL (`STORAGE_UPLOAD_TTL`, default 86400 s) restarted by every accepted
  chunk. The chunk *data* is released by `storage:uploads:purge` (dry run unless
  `--commit`); on S3 it sweeps unfinished multipart uploads older than the TTL.
  Pair it with a bucket `AbortIncompleteMultipartUpload` lifecycle rule where the
  provider has one.
- **Encryption at rest**, off by default (`STORAGE_ENCRYPT`). Every object is
  encrypted through the existing `EncryptionPort`, in authenticated frames (index,
  final flag and header digest are inside each frame's plaintext), so truncation,
  reordering, duplication, splicing from another object and a relabelled key
  version are all refused rather than served. `EncryptingStorage` is a decorator
  and is the per-bucket unit: the plugin wraps the one bucket it is configured for;
  a project with several wraps the ones it wants.
  Resumable uploads into an encrypted bucket encrypt each chunk as it arrives, so
  no plaintext is staged.
- **Key rotation.** Objects record a key-version label
  (`STORAGE_ENCRYPT_KEY_VERSION`). `storage:rekey` finds objects written under
  another version and re-encrypts them: dry run by default, `--verify` decrypts
  everything without writing, `--commit` rewrites, `--after=<key>` resumes, and a
  second run touches only what the first missed. A copy is proved to decrypt to
  the same bytes before it replaces anything, an object that will not decrypt is
  left untouched, and an object rewritten by someone else mid-run is skipped. The
  same command encrypts legacy plaintext objects when encryption is first enabled.
- `STORAGE_ENCRYPT_PLAINTEXT_READS` (default off): serve objects that have no
  envelope, only while moving an existing bucket across.
- `tests/bootstrap.php`, so the suite runs against the kernel checkout without a
  `vendor/` of its own.

### Behaviour to know about

- An encrypted bucket does not implement `RangeReadableStorage`, ignores
  `visibility` (everything is private) and refuses `temporaryUrl()`: a direct URL
  would serve ciphertext. Ciphertext is about 1.8x the plaintext, because the
  `EncryptionPort` returns base64-of-JSON-of-base64.
- `.resumable` is a reserved directory name on the local driver; no public method
  accepts a path under it.
