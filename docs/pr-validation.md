# Client pull request validation

The required GitHub Actions check is `Qelray client checks`. It runs on pull requests to main and pushes to main. The checkout verifies the SHA-256 event revision and the job has read-only repository access. The job needs no release inputs, signing credentials or third-party actions.

Run from the repository root with Python 3 on Linux.

```sh
python3 -B scripts/check_android_version.py
(cd scripts && python3 -B -m unittest -v test_android_version test_android_source test_android_reproducibility test_android_licenses test_package_desktop)
```

An invalid package ID, version regression against the pilot floor, or a failed packaging test must block the check. These lightweight checks do not compile or sign an APK.
