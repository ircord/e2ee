# Encryption core changelog

## Unreleased

### New

- The first, experimental version of the encryption core: clients can create
  account and device keys, start and join encrypted direct messages, send and
  read messages of any length, add and remove devices, and compare security
  codes, in the desktop and the web build alike.
- Encrypted groups of up to 32 people, with a title and admins kept inside
  the encryption, whose changes settle alike on every device without a
  central log, and the version 2 wire specification with the objects that
  carry keys and group changes between IRCord servers over IRC; device state
  from the first version opens as it is.

- A device can be added with a passkey instead of a code from another
  device, once the person turns that passkey on: the core seals the
  identity key under the passkey's PRF output for the server to store,
  creates a device from it, keeps an account record of verified people and
  encrypted conversations, and hands the passkey's output from a browser
  page to a desktop app sealed to the app's key. A device approved by this
  version also receives the identity key, sealed to that device, so losing
  the first device no longer ends adding devices; devices that hold it
  converge when two of them sign a device list at once. Wire specification
  version 3; device state of versions 1 and 2 opens as it is.
- A desktop app can turn a passkey on for adding devices: a browser page
  hands it the passkey's output together with a secret the server releases
  only for a signed prompt of that passkey, and only such a hand-off, of
  the passkey the person chose, can seal the passkey's copy of the
  identity key (`open_with_secret`, `seal_passkey_wrap_from_handoff`,
  `sealHandoffWithSecret`).

### Fixed

- The core now decides which devices may join an encrypted chat, from the
  server's answer as it arrived (`admit`): a device list that is withheld,
  older, another account's or invalid, a relabelled key package, and an
  account that never published a list add nothing, and the reason for each
  device held back is reported. The adding calls take the server's answer
  instead of key packages and expected devices, `next_device_list`,
  `sign_out` and `remove_unlisted` replace signing, checking and removing by
  hand, a device added with a code or a passkey starts from the list its
  approver or the account record hands over (`own_device_list`,
  `anchor_device_list`; the core stamps the list into records it seals and
  anchors it from records it opens), so a replayed list older than that is
  refused, and `key_package_device`, `check_device_list`, `sign_device_list`
  and `remove_devices` are gone. Device state of versions 1 to 3 opens as
  it is.
- The wire specification now pins how attached files are encrypted
  (AES-256-GCM, nonce first, as the web client does) and that group ids are
  written as 32 lowercase hex digits everywhere, so the web and desktop
  clients can open each other's files and use the same group logs. The core
  gains `seal_file` and `open_file`, and test vectors for both.
