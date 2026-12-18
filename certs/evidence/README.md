# Toolchain lock snapshots

`Cargo.lock.af04ac87` is the exact `Cargo.lock` at engine commit
`af04ac8723f4a7e9b9563085072180e72c3b3c74`, the commit recorded in
`certs/paired_echo.cert.json`. Its SHA-256 is
`0xfd7815b24d1ad839714da11207849ac04349c9ff3339b49a1badff2d616da338`.

The certificate binds this snapshot, not the live workspace `Cargo.lock`, so
unrelated dependency changes on main do not invalidate the model-check record.
The checker verifies the snapshot's hash; it never reads the live workspace
lock.
