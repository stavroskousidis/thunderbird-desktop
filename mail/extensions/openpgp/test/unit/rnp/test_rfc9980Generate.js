/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Tests generating the post-quantum key types of RFC 9980 (Post-Quantum
 * Cryptography in OpenPGP) with RNP.genKey(), the way the key wizard
 * does: which key types are offered, the keys that are generated, and
 * that they can be used. The key wizard's dialog itself is not tested
 * here (see browser_keyWizard.js).
 *
 * Generation runs only for the key types the library supports; the
 * refusal of a key type the library doesn't support runs with every
 * library.
 */

"use strict";

const { RNP } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/RNP.sys.mjs"
);
const { EnigmailConstants } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/constants.sys.mjs"
);
const { EnigmailKeyRing } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/keyRing.sys.mjs"
);
const { OpenPGPMasterpass } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/masterpass.sys.mjs"
);
const { PgpSqliteDb2 } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/sqliteDb.sys.mjs"
);
const { OpenPGPTestUtils } = ChromeUtils.importESModule(
  "resource://testing-common/mail/OpenPGPTestUtils.sys.mjs"
);

// The key types the key wizard may offer, default first: the signature
// algorithm of the v6 primary key and the encryption algorithm of its
// v6 subkey (RFC 9980, sections 2.1 and 3.5).
const KEY_TYPES = [
  { primary: "ML-DSA-65+ED25519", subkey: "ML-KEM-768+X25519" },
  { primary: "ML-DSA-87+ED448", subkey: "ML-KEM-1024+X448" },
  { primary: "SLH-DSA-SHAKE-256s", subkey: "ML-KEM-1024+X448" },
  { primary: "SLH-DSA-SHAKE-128s", subkey: "ML-KEM-768+X25519" },
  { primary: "SLH-DSA-SHAKE-128f", subkey: "ML-KEM-768+X25519" },
];

const TEXT = "Post-quantum key generation test.\r\nSecond line.\r\n";

/**
 * The key ID of a v6 key: the first 16 hex digits of its fingerprint
 * (RFC 9580, section 5.5.4.3).
 *
 * @param {string} fpr - The fingerprint.
 * @returns {string}
 */
function keyIdOfV6(fpr) {
  return fpr.substring(0, 16);
}

/**
 * Whether the library supports both algorithms of a key type.
 *
 * @param {object} type - An entry of KEY_TYPES.
 * @returns {boolean}
 */
function supported(type) {
  return (
    RNP.supportsPublicKeyAlgorithm(type.primary) &&
    RNP.supportsPublicKeyAlgorithm(type.subkey)
  );
}

/**
 * Run a function while RNP.supportsPublicKeyAlgorithm() answers "not
 * supported" for the given algorithm.
 *
 * @param {string} algo - The algorithm the library seems not to support.
 * @param {Function} func - The function to run.
 */
async function withoutAlgorithm(algo, func) {
  const original = RNP.supportsPublicKeyAlgorithm;
  RNP.supportsPublicKeyAlgorithm = name =>
    name != algo && original.call(RNP, name);
  try {
    await func();
  } finally {
    RNP.supportsPublicKeyAlgorithm = original;
  }
}

/**
 * The number of keys in the keyring.
 *
 * @returns {integer}
 */
function keyCount() {
  EnigmailKeyRing.clearCache();
  return EnigmailKeyRing.getAllKeys().keyList.length;
}

/**
 * Generate a key as the key wizard does after "Generate key".
 *
 * @param {string} userId - The user ID.
 * @param {string} keyType - The key type, as the wizard passes it.
 * @param {integer} expiryDays - Days until the key expires, or 0.
 * @returns {Promise<?string>} the key ID, or null.
 */
async function generateLikeWizard(userId, keyType, expiryDays) {
  const password = await OpenPGPMasterpass.retrieveOpenPGPPassword();
  const keyId = await RNP.genKey(userId, keyType, 0, expiryDays, password);
  await RNP.saveKeyRings();
  if (!keyId) {
    return null;
  }
  EnigmailKeyRing.clearCache();
  const revocation = await RNP.unlockAndGetNewRevocation(
    `0x${keyId}`,
    password,
    true
  );
  Assert.ok(
    revocation.includes("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
    `${keyType}: the wizard's revocation certificate`
  );
  return keyId;
}

/**
 * Arguments for RNP.encryptAndOrSign().
 *
 * @param {object} changes - Arguments that differ from the defaults.
 * @returns {object}
 */
function cryptArgs(changes) {
  return {
    aliasKeys: new Map(),
    armor: true,
    bcc: [],
    encrypt: false,
    encryptToSender: false,
    sender: "",
    senderKeyIsExternal: false,
    sigTypeClear: false,
    sigTypeDetached: false,
    sign: false,
    signatureHash: "SHA256",
    to: [],
    ...changes,
  };
}

add_setup(async function () {
  do_get_profile();
  await OpenPGPTestUtils.initOpenPGP();
});

/**
 * The key types offered are those the library supports, in the order of
 * KEY_TYPES, and nothing else is accepted as a post-quantum key type.
 */
add_task(async function testKeyTypes() {
  const offered = RNP.getGeneratablePQCKeyTypes();
  info(`offered: ${offered.map(t => t.primary).join(", ") || "none"}`);

  for (const type of KEY_TYPES) {
    const can = RNP.canGeneratePQCKeyType(type.primary);
    if (can) {
      Assert.ok(
        supported(type),
        `${type.primary}: offered only if the library supports both algorithms`
      );
    }
    Assert.equal(
      offered.some(t => t.primary == type.primary),
      can,
      `${type.primary}: offered if and only if it can be generated`
    );
  }
  Assert.deepEqual(
    offered,
    KEY_TYPES.filter(t => RNP.canGeneratePQCKeyType(t.primary)),
    "the key types offered, with their subkey algorithms, in order"
  );

  // A library that supports the two algorithms every implementation must
  // support (RFC 9980, section 2.1) supports v6 keys, and must be able
  // to generate the default key type.
  if (supported(KEY_TYPES[0])) {
    Assert.ok(
      RNP.canGeneratePQCKeyType(KEY_TYPES[0].primary),
      "the default key type can be generated"
    );
  }

  for (const name of [
    "RSA",
    "ECC",
    "PQC",
    "ED25519",
    "ML-KEM-768+X25519",
    "ML-KEM-1024+X448",
    "ML-DSA-65+Ed25519",
    "",
  ]) {
    Assert.ok(
      !RNP.canGeneratePQCKeyType(name),
      `"${name}" is not a post-quantum key type`
    );
  }
});

/**
 * Each key type the library supports: the key is a v6 key of the
 * algorithm, with one v6 encryption subkey of the paired algorithm, the
 * expiration that was asked for, accepted as a personal key, and it can
 * sign, be encrypted to, decrypt and verify.
 */
add_task(async function testGenerate() {
  const offered = RNP.getGeneratablePQCKeyTypes();
  for (const [i, type] of offered.entries()) {
    const email = `pqc-gen-${i}@example.com`;
    // The default key type without expiration, the others with.
    const expiryDays = i == 0 ? 0 : 730;
    const keyId = await generateLikeWizard(
      `PQC Gen ${i} <${email}>`,
      type.primary,
      expiryDays
    );
    Assert.ok(keyId, `${type.primary}: genKey() returns a key ID`);

    EnigmailKeyRing.clearCache();
    const keyObj = EnigmailKeyRing.getKeyById(keyId);
    Assert.ok(keyObj, `${type.primary}: the key is in the keyring`);
    Assert.equal(keyObj.version, 6, `${type.primary}: a v6 key`);
    Assert.equal(keyObj.fpr.length, 64, `${type.primary}: v6 fingerprint`);
    Assert.equal(keyObj.keyId, keyIdOfV6(keyObj.fpr), `${type.primary}: ID`);
    Assert.equal(keyObj.algoSym, type.primary, `${type.primary}: algorithm`);
    Assert.ok(keyObj.secretAvailable, `${type.primary}: secret key`);
    Assert.ok(
      keyObj.secretMaterial,
      `${type.primary}: secret key material available`
    );
    Assert.ok(
      /s/.test(keyObj.keyUseFor) && /c/.test(keyObj.keyUseFor),
      `${type.primary}: the primary key certifies and signs (${keyObj.keyUseFor})`
    );
    Assert.ok(
      await PgpSqliteDb2.isAcceptedAsPersonalKey(keyObj.fpr),
      `${type.primary}: accepted as a personal key`
    );

    Assert.equal(keyObj.subKeys.length, 1, `${type.primary}: one subkey`);
    const sub = keyObj.subKeys[0];
    Assert.equal(sub.version, 6, `${type.primary}: a v6 subkey`);
    Assert.equal(sub.algoSym, type.subkey, `${type.primary}: subkey algorithm`);
    Assert.ok(
      /e/.test(sub.keyUseFor) && !/s/.test(sub.keyUseFor),
      `${type.primary}: the subkey encrypts (${sub.keyUseFor})`
    );

    for (const [what, k] of [
      ["primary key", keyObj],
      ["subkey", sub],
    ]) {
      if (expiryDays == 0) {
        Assert.equal(k.expiryTime, 0, `${type.primary}: ${what} no expiry`);
      } else {
        Assert.equal(
          k.expiryTime,
          k.keyCreated + expiryDays * 24 * 60 * 60,
          `${type.primary}: ${what} expires after ${expiryDays} days`
        );
      }
    }

    // RFC 9980, section 3.5: no v4 subkey may be added to a v6 key.
    Assert.ok(
      !RNP.canGenerateV4PQCEncryptionSubkeyByFpr(keyObj.fpr),
      `${type.primary}: no v4 post-quantum subkey for a v6 key`
    );

    // The key encrypted to is the new subkey.
    Assert.equal(
      RNP.getSuitableEncryptKeyFprByFpr(keyObj.fpr),
      sub.fpr,
      `${type.primary}: the key to encrypt to`
    );

    // Encrypted and signed, to the own email address. The key is
    // protected with the automatic passphrase, which is used to unlock.
    const encryptResult = {};
    const encrypted = await RNP.encryptAndOrSign(
      TEXT,
      cryptArgs({
        encrypt: true,
        sign: true,
        sender: `0x${keyId}`,
        to: [`<${email}>`],
      }),
      encryptResult
    );
    Assert.equal(encryptResult.exitCode, 0, `${type.primary}: encrypted`);

    const result = await RNP.decrypt(encrypted, {
      fromAddr: email,
      maxOutputLength: encrypted.length * 100,
      noOutput: false,
      uiFlags: EnigmailConstants.UI_PGP_MIME,
      verifyOnly: false,
      msgDate: new Date(),
    });
    Assert.equal(result.exitCode, 0, `${type.primary}: decrypted`);
    Assert.equal(result.decryptedData, TEXT, `${type.primary}: the text`);
    Assert.equal(
      result.encToDetails.myRecipKey.keyId,
      sub.keyId,
      `${type.primary}: decrypted with the subkey`
    );
    Assert.ok(
      result.statusFlags & EnigmailConstants.GOOD_SIGNATURE,
      `${type.primary}: good signature (flags ${result.statusFlags})`
    );
    Assert.ok(
      result.extStatusFlags & EnigmailConstants.EXT_SELF_IDENTITY,
      `${type.primary}: signed by a personal key`
    );
    Assert.equal(result.keyId, keyId, `${type.primary}: the signer`);
  }
});

/**
 * A key type is refused, and nothing is generated, if the library
 * doesn't support one of its algorithms, and for names that are not a
 * post-quantum key type.
 */
add_task(async function testRefused() {
  const before = keyCount();

  for (const algo of ["ML-DSA-65+ED25519", "ML-KEM-768+X25519"]) {
    await withoutAlgorithm(algo, async () => {
      Assert.ok(
        !RNP.canGeneratePQCKeyType(KEY_TYPES[0].primary),
        `without ${algo}: the default key type can't be generated`
      );
      Assert.ok(
        !RNP.getGeneratablePQCKeyTypes().some(
          t => t.primary == algo || t.subkey == algo
        ),
        `without ${algo}: no key type with it is offered`
      );
      Assert.equal(
        await generateLikeWizard(
          "Refused <pqc-refused@example.com>",
          KEY_TYPES[0].primary,
          0
        ),
        null,
        `without ${algo}: genKey() refuses the default key type`
      );
    });
  }

  for (const name of ["PQC", "ML-KEM-768+X25519", "ML-DSA-65+Ed25519"]) {
    Assert.equal(
      await generateLikeWizard("Refused <pqc-refused@example.com>", name, 0),
      null,
      `genKey() refuses "${name}"`
    );
  }

  Assert.equal(keyCount(), before, "no key was generated");
});
