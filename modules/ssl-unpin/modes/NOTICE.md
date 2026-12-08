# Vendored scripts

`config.js` and everything under `android/` are vendored from
<https://github.com/httptoolkit/frida-interception-and-unpinning>
(commit on the `main` branch at vendor time), unmodified.

- License: GNU AGPL-3.0-or-later (see the upstream repo's `LICENSE`).
- Copyright: Tim Perry <tim@httptoolkit.com> and contributors.
- Integrity: each file's sha256 is pinned in `../module.yaml`; `mask` refuses
  to inject a script whose hash doesn't match before running it.

Do not edit these files in place — if you need a change, vendor a newer
upstream revision and re-pin the hashes instead.
