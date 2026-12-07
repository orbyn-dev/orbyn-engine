# orbyn-crypto

Keys and the operations devices use: symmetric sealing with XChaCha20-Poly1305 (`SymmetricKey`), Ed25519 signatures (`DeviceKeys`), X25519 key wrapping between devices (`wrap_key` / `unwrap_key`), NIST P-256 service-envelope wrapping (`wrap_key_p256` / `unwrap_key_p256`), service-key certification statements (`service_key`), sign-up proof of work (`pow`), constant-time secret comparison (`constant_time_secret_eq`), and the recovery key (`RecoveryKey`). Runs on devices, including the web as WebAssembly; the server only ever sees public keys and ciphertext.
