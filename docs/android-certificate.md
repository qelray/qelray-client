# Verify Qelray for Android

The production signing certificate for `app.qelray.android` has this SHA-256 fingerprint.

```text
5ff01b9a6d2168cdab06cfb83b253d86d5fdc6c8d6da4e09d67d1e5906a94d0c
```

Before installing, run the Android SDK Build Tools command below with the path to the downloaded APK.

```sh
apksigner verify --verbose --print-certs path/to/qelray.apk
```

Require a successful verification and exactly one signer. Compare the entire
`Signer #1 certificate SHA-256 digest` with the fingerprint above. Stop if
verification fails, the signer count differs or the fingerprint does not match.

The certificate fingerprint identifies the signer. The separate APK checksum
identifies one specific download and changes between builds.
